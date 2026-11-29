// A machine with no network: what its kernel says of addresses that are not its own, to a TCP
// socket that connects, to a datagram socket that connects or sends, and to a program that asks
// from where an address would be reached (com.apple.netsrc). ipswrun's machine is one unless it
// is run with --network. A Mac prints the same once its addresses are taken away, which is how
// expected/nowhere/native.txt was made (macOS 27.2, `ipconfig set en0 NONE` and `NONE-V6`); on
// one with a network it prints what that network makes of each address.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

// What <sys/kern_control.h> and <sys/sys_domain.h> have, which the iPhone's headers leave out.
#define SYSPROTO_CONTROL 2
#define AF_SYS_CONTROL 2
struct ctl_info {
	unsigned ctl_id;
	char ctl_name[96];
};
struct sockaddr_ctl {
	unsigned char sc_len, sc_family;
	unsigned short ss_sysaddr;
	unsigned sc_id, sc_unit, sc_reserved[5];
};
#define CTLIOCGINFO _IOWR('N', 3, struct ctl_info)

static void rang(int sig) {}

static const char *said(long r) {
	static char text[4][64];
	static int next;
	char *t = text[next++ & 3];
	if (r < 0)
		snprintf(t, 64, "%s", strerror(errno));
	else
		snprintf(t, 64, "%ld", r);
	return t;
}

static int address(const char *to, struct sockaddr_storage *a, socklen_t *len) {
	memset(a, 0, sizeof *a);
	if (strchr(to, ':')) {
		struct sockaddr_in6 *s = (void *)a;
		s->sin6_len = *len = sizeof *s;
		s->sin6_family = AF_INET6;
		s->sin6_port = htons(80);
		inet_pton(AF_INET6, to, &s->sin6_addr);
		return AF_INET6;
	}
	struct sockaddr_in *s = (void *)a;
	s->sin_len = *len = sizeof *s;
	s->sin_family = AF_INET;
	s->sin_port = htons(80);
	inet_pton(AF_INET, to, &s->sin_addr);
	return AF_INET;
}

static void name(int fd) {
	struct sockaddr_storage n;
	socklen_t l = sizeof n;
	char t[64] = "";
	if (getsockname(fd, (void *)&n, &l)) {
		printf("its name: %s", strerror(errno));
		return;
	}
	if (n.ss_family == AF_INET)
		inet_ntop(AF_INET, &((struct sockaddr_in *)&n)->sin_addr, t, sizeof t);
	else
		inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&n)->sin6_addr, t, sizeof t);
	printf("its name: %s, with a port: %d", t, ((struct sockaddr_in *)&n)->sin_port != 0);
}

static void connected(const char *to, int kind, int waits) {
	struct sockaddr_storage a;
	socklen_t len, size = sizeof(int);
	int family = address(to, &a, &len), fd = socket(family, kind, 0), wrong = -1;
	if (!waits) fcntl(fd, F_SETFL, O_NONBLOCK);
	alarm(8); // a Mac with a network may wait for an answer
	long r = connect(fd, (void *)&a, len);
	alarm(0);
	printf("%s, %s, to %s: connect %s; ", kind == SOCK_STREAM ? "TCP" : "UDP", waits ? "waiting" : "not waiting", to, said(r));
	struct pollfd p = {fd, POLLIN | POLLOUT, 0};
	int polled = poll(&p, 1, 0);
	getsockopt(fd, SOL_SOCKET, SO_ERROR, &wrong, &size);
	printf("poll %d, %#x; wrong %d; ", polled, p.revents, wrong);
	name(fd);
	printf("; connected again %s; a send %s", said(connect(fd, (void *)&a, len)), said(send(fd, "x", 1, 0)));
	if (kind == SOCK_DGRAM) {
		int fresh = socket(family, kind, 0);
		printf("; sent to by a fresh one %s, ", said(sendto(fresh, "x", 1, 0, (void *)&a, len)));
		name(fresh);
		close(fresh);
	}
	printf("\n");
	close(fd);
}

int main(void) {
	// Of each kind of address measured, but 224.0.0.0 to 239.255.255.255 and the rest of
	// 127.0.0.0/8 for datagrams, which a Mac with no network sends by its loopback.
	static const char *tcp[] = {"192.168.64.1", "1.1.1.1", "169.254.1.1", "0.0.0.1", "240.0.0.1", "224.0.0.251", "255.255.255.255", "2001:db8::1", "fe80::1", "::2", "ff02::fb"};
	static const char *udp[] = {"192.168.64.1", "1.1.1.1", "169.254.1.1", "0.0.0.1", "240.0.0.1", "255.255.255.255", "2001:db8::1", "fe80::1", "::2", "ff02::fb", "::ffff:1.1.1.1"};
	static const char *asked[] = {"192.168.64.1", "1.1.1.1", "169.254.1.1", "0.0.0.1", "240.0.0.1", "224.0.0.251", "255.255.255.255", "2001:db8::1", "fe80::1", "::2", "ff02::fb", "::ffff:1.1.1.1", "2002::1", "2001::1", "fc00::1", "fec0::1", "3ffe::1"};
	struct sigaction sa = {0};
	sa.sa_handler = rang;
	sigaction(SIGALRM, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);
	for (int i = 0; i < 11; i++) {
		connected(tcp[i], SOCK_STREAM, 1);
		connected(tcp[i], SOCK_STREAM, 0);
	}
	for (int i = 0; i < 11; i++) connected(udp[i], SOCK_DGRAM, 1);

	int control = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
	struct ctl_info part = {0};
	strcpy(part.ctl_name, "com.apple.netsrc");
	ioctl(control, CTLIOCGINFO, &part);
	struct sockaddr_ctl to = {.sc_len = sizeof to, .sc_family = AF_SYSTEM, .ss_sysaddr = AF_SYS_CONTROL, .sc_id = part.ctl_id};
	printf("com.apple.netsrc: %s\n", said(connect(control, (struct sockaddr *)&to, sizeof to)));
	for (int i = 0; i < 17; i++)
		for (int version = 1; version <= 2; version++) {
			unsigned char q[36] = {0}, a[128];
			q[0] = version;
			if (strchr(asked[i], ':')) {
				q[8] = 28, q[9] = AF_INET6;
				inet_pton(AF_INET6, asked[i], q + 16);
			} else {
				q[8] = 16, q[9] = AF_INET;
				inet_pton(AF_INET, asked[i], q + 12);
			}
			long sent = send(control, q, sizeof q, 0);
			printf("from where %s is reached, version %d: %s", asked[i], version, said(sent));
			if (sent >= 0) {
				long got = recv(control, a, sizeof a, MSG_DONTWAIT);
				printf(", answered in %s bytes:", said(got));
				for (int k = 0; k < got; k++) printf("%s%02x", k % 4 ? "" : " ", a[k]);
			}
			printf("\n");
		}
	return 0;
}
