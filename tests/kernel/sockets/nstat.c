// The part of the kernel that tells of the network's traffic (com.apple.network.statistics),
// asked over a control socket by a user: that it is there and takes a connection, what it
// holds, and what it refuses and how it says so. Its number is the machine's own and not said.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <unistd.h>

static int s;

static void say(const char *what, const char *hex) {
	unsigned char m[256];
	int n = (int)strlen(hex) / 2;
	for (int i = 0; i < n; i++) {
		unsigned v;
		sscanf(hex + 2 * i, "%2x", &v);
		m[i] = (unsigned char)v;
	}
	errno = 0;
	ssize_t r = send(s, m, n, 0);
	printf("%s (%s): %zd errno %d\n", what, hex, r, errno);
	for (;;) {
		struct pollfd p = {s, POLLIN, 0};
		if (poll(&p, 1, 300) <= 0) {
			printf(" no more\n");
			return;
		}
		unsigned char b[4096];
		ssize_t k = recv(s, b, sizeof b, 0);
		printf(" %zd bytes:", k);
		for (ssize_t i = 0; i < k; i++)
			printf("%s%02x", i % 4 ? "" : " ", b[i]);
		printf("\n");
	}
}

int main(void) {
	s = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
	struct ctl_info ci;
	memset(&ci, 0, sizeof ci);
	strlcpy(ci.ctl_name, "com.apple.network.statistics", sizeof ci.ctl_name);
	errno = 0;
	int r = ioctl(s, CTLIOCGINFO, &ci);
	printf("its number asked: %d errno %d, one given: %s\n", r, errno, ci.ctl_id ? "yes" : "no");
	struct sockaddr_ctl sc = {sizeof sc, AF_SYSTEM, AF_SYS_CONTROL, ci.ctl_id, 0};
	errno = 0;
	r = connect(s, (struct sockaddr *)&sc, sizeof sc);
	printf("connect: %d errno %d\n", r, errno);
	struct sockaddr_ctl peer;
	socklen_t l = sizeof peer;
	r = getpeername(s, (struct sockaddr *)&peer, &l);
	printf("connected to: %d, its number: %s, a connection of its own: %s\n", r, peer.sc_id == ci.ctl_id ? "yes" : "no", peer.sc_unit ? "yes" : "no");
	int v = -1;
	l = sizeof v;
	getsockopt(s, SOL_SOCKET, SO_RCVBUF, &v, &l);
	printf("holds %d", v);
	l = sizeof v;
	getsockopt(s, SOL_SOCKET, SO_SNDBUF, &v, &l);
	printf(", sends %d\n", v);
	fcntl(s, F_SETFL, O_NONBLOCK);
	unsigned char b[64];
	errno = 0;
	ssize_t k = recv(s, b, sizeof b, 0);
	printf("received with nothing asked: %zd errno %d\n", k, errno);
	say("to be told of the system's numbers", "0000000000000000f003000010000100");
	say("the same with no flags and a name", "0500000000000000f003000010000000");
	say("a kind there is none of", "09000000000000000f27000010000000");
	say("a length that is not its own, with more after", "0900000000000000f003000014000300aabbccdd");
	say("no length", "0900000000000000f003000000000300");
	say("eight bytes", "0900000000000000");
	say("fifteen bytes", "0900000000000000f0030000100000");
	say("nothing", "");
	return 0;
}
