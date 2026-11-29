// A control socket, by which a program talks to a part of the kernel that has a name, and the
// one part every program that looks an address up talks to: com.apple.netsrc, which says from
// which of the machine's addresses a destination would be reached and what is known of the
// way there. It says how often a connection to 127.0.0.1 was tried and made as how much more
// often than before, since a Mac has its own count. It prints the same natively on a Mac as
// under ipswrun.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <termios.h>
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

static const char *said(long r) {
	static char text[8][48];
	static int next;
	char *t = text[next++ % 8];
	if (r < 0)
		snprintf(t, 48, "%s", strerror(errno));
	else
		snprintf(t, 48, "%ld", r);
	return t;
}

struct request {
	unsigned version, interface;
	union {
		struct sockaddr_in in;
		struct sockaddr_in6 in6;
	} to;
};

struct answer {
	union {
		struct sockaddr_in in;
		struct sockaddr_in6 in6;
	} from;
	unsigned least, tried, made, flags;
	unsigned short label, precedence, to_label, to_precedence, interface, unused;
};

static int control, tried, made;

static struct request about(int version, int family, const char *address) {
	struct request q;
	memset(&q, 0, sizeof q);
	q.version = version;
	if (family == AF_INET) {
		q.to.in.sin_len = sizeof q.to.in, q.to.in.sin_family = AF_INET;
		inet_pton(AF_INET, address, &q.to.in.sin_addr);
	} else {
		q.to.in6.sin6_len = sizeof q.to.in6, q.to.in6.sin6_family = AF_INET6;
		inet_pton(AF_INET6, address, &q.to.in6.sin6_addr);
	}
	return q;
}

// asked sends a request and prints the answer: where from, and of the way there what is the
// machine's own to say but for its counts, which are said as how much they grew.
static void asked(const char *what, int version, int family, const char *address) {
	struct request q = about(version, family, address);
	struct answer a;
	char from[64] = "";
	memset(&a, 0xee, sizeof a);
	long sent = send(control, &q, sizeof q, 0);
	printf("%s: sent %s", what, said(sent));
	if (sent < 0) {
		printf("\n");
		return;
	}
	long got = recv(control, &a, sizeof a, 0);
	printf(", answered in %s bytes", said(got));
	if (a.from.in.sin_family == AF_INET)
		inet_ntop(AF_INET, &a.from.in.sin_addr, from, sizeof from);
	else
		inet_ntop(AF_INET6, &a.from.in6.sin6_addr, from, sizeof from);
	printf(": from %s (an address of %d bytes)", from, a.from.in.sin_len);
	if (version == 2) {
		printf(", flags %#x, label %d, precedence %d, the destination's %d and %d, by the interface %d", a.flags, a.label, a.precedence, a.to_label, a.to_precedence, a.interface);
		if (family == AF_INET && !strcmp(address, "127.0.0.1")) {
			printf(", tried %d more and made %d more", (int)a.tried - tried, (int)a.made - made);
			if ((int)a.made - made > 0)
				printf(", and the least time one took is known: %d", a.least != 0);
			tried = a.tried, made = a.made;
		}
	} else {
		unsigned short *v = (unsigned short *)&a.least;
		printf(", flags %#x, label %d, precedence %d, the destination's %d and %d", v[0], v[1], v[2], v[3], v[4]);
	}
	printf("\n");
}

// seen is what one of a kqueue's filters says of the control socket, asked afresh.
static const char *seen(int filter) {
	static char text[4][48];
	static int next;
	char *t = text[next++ % 4];
	struct kevent k, o;
	struct timespec none = {0, 0};
	int kq = kqueue();
	EV_SET(&k, control, filter, EV_ADD, 0, 0, NULL);
	memset(&o, 0, sizeof o);
	int r = kevent(kq, &k, 1, &o, 1, &none);
	close(kq);
	if (r == 1)
		snprintf(t, 48, "%ld", (long)o.data);
	else
		snprintf(t, 48, "nothing");
	return t;
}

static int option(int which) {
	int v = -1;
	socklen_t len = sizeof v;
	if (getsockopt(control, SOL_SOCKET, which, &v, &len))
		return -errno;
	return v;
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	control = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
	printf("a control socket: %s; a raw one: %s", control < 0 ? strerror(errno) : "made", said(socket(PF_SYSTEM, SOCK_RAW, SYSPROTO_CONTROL)));
	struct stat st;
	fstat(control, &st);
	struct pollfd can = {control, POLLIN | POLLOUT, 0};
	poll(&can, 1, 0);
	struct termios term;
	int kind = -1;
	printf("; mode %o, of the kind %d, holding %d to receive and %d to send; poll says it can be read %d, written %d; what kind of device: %s; whether it is a terminal: %s; a kqueue: %s to read, %s to write; with blocks of %d; cut to no length: %s", st.st_mode, option(SO_TYPE), option(SO_RCVBUF), option(SO_SNDBUF), !!(can.revents & POLLIN), !!(can.revents & POLLOUT), said(ioctl(control, FIODTYPE, &kind)), said(ioctl(control, TIOCGETA, &term)), seen(EVFILT_READ), seen(EVFILT_WRITE), (int)st.st_blksize, said(ftruncate(control, 0)));
	struct ctl_info part, none;
	memset(&part, 0, sizeof part), memset(&none, 0, sizeof none);
	strlcpy(part.ctl_name, "com.apple.netsrc", sizeof part.ctl_name), strlcpy(none.ctl_name, "com.example.none", sizeof none.ctl_name);
	struct ctl_info unnamed, endless;
	memset(&unnamed, 0, sizeof unnamed), memset(&endless, 'a', sizeof endless);
	printf("\nthe number of a part with no name: %s; with a name that does not end: %s", said(ioctl(control, CTLIOCGINFO, &unnamed)), said(ioctl(control, CTLIOCGINFO, &endless)));
	printf("; of com.apple.netsrc: %s, one it has: %d; of a part there is not: %s", said(ioctl(control, CTLIOCGINFO, &part)), part.ctl_id != 0, said(ioctl(control, CTLIOCGINFO, &none)));
	struct sockaddr_ctl to = {.sc_len = sizeof to, .sc_family = AF_SYSTEM, .ss_sysaddr = AF_SYS_CONTROL, .sc_id = part.ctl_id}, who;
	printf("; a send before it is connected: %s; connected: %s; again: %s", said(send(control, "x", 1, 0)), said(connect(control, (struct sockaddr *)&to, sizeof to)), said(connect(control, (struct sockaddr *)&to, sizeof to)));
	socklen_t len = sizeof who;
	memset(&who, 0, sizeof who);
	long r = getpeername(control, (struct sockaddr *)&who, &len);
	printf("; whom it is connected to: %s, in %u bytes, that part %d, at a connection of its own %d", said(r), len, who.sc_id == part.ctl_id, who.sc_unit != 0);
	len = sizeof who;
	printf("; its own name: %s; holding %d to receive and %d to send\n", said(getsockname(control, (struct sockaddr *)&who, &len)), option(SO_RCVBUF), option(SO_SNDBUF));
	struct sockaddr_ctl wrong = to;
	wrong.sc_id = 99999;
	int other = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
	printf("connected to a number there is not: %s\n", said(connect(other, (struct sockaddr *)&wrong, sizeof wrong)));
	close(other);

	// Before anything else connects to 127.0.0.1, so that the counts are from here on.
	struct request first = about(2, AF_INET, "127.0.0.1");
	struct answer base;
	send(control, &first, sizeof first, 0), recv(control, &base, sizeof base, 0);
	tried = base.tried, made = base.made;
	asked("how 127.0.0.1 is reached", 2, AF_INET, "127.0.0.1");
	asked("asked as the older kind", 1, AF_INET, "127.0.0.1");
	asked("how ::1 is reached", 2, AF_INET6, "::1");
	asked("asked as the older kind", 1, AF_INET6, "::1");
	asked("a kind of request there is not yet", 3, AF_INET, "127.0.0.1");
	asked("of no kind", 0, AF_INET, "127.0.0.1");
	asked("how no address is reached", 2, AF_INET, "0.0.0.0");
	asked("and no address of the longer kind", 2, AF_INET6, "::");
	struct request shorter = about(2, AF_INET, "127.0.0.1");
	shorter.to.in.sin_len = 15;
	printf("about an address that says it is shorter than its kind: %s\n", said(send(control, &shorter, sizeof shorter, 0)));
	struct request odd = about(2, AF_INET, "127.0.0.1");
	odd.to.in.sin_family = AF_UNIX;
	printf("a request of 4 bytes: %s; about an address of another family: %s\n", said(send(control, &odd, 4, 0)), said(send(control, &odd, sizeof odd, 0)));

	// A connection made, one refused, and what the kernel then says is known of the way.
	int lis = socket(AF_INET, SOCK_STREAM, 0), in = socket(AF_INET, SOCK_STREAM, 0), out = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	bind(lis, (struct sockaddr *)&a, sizeof a);
	listen(lis, 4);
	len = sizeof a;
	getsockname(lis, (struct sockaddr *)&a, &len);
	connect(in, (struct sockaddr *)&a, sizeof a);
	int got = accept(lis, NULL, NULL);
	asked("after a connection to 127.0.0.1", 2, AF_INET, "127.0.0.1");
	fstat(control, &st);
	struct request twice = about(1, AF_INET, "127.0.0.1");
	send(control, &twice, sizeof twice, 0), send(control, &first, sizeof first, 0);
	struct stat with;
	fstat(control, &with);
	printf("connected it has blocks of %d and is %lld long; with two answers waiting it is %lld long, and a kqueue says %s to read, %s to write\n", (int)st.st_blksize, (long long)st.st_size, (long long)with.st_size, seen(EVFILT_READ), seen(EVFILT_WRITE));
	recv(control, &base, sizeof base, 0), recv(control, &base, sizeof base, 0);
	close(got), close(in);
	struct sockaddr_in none_at = a, mine = {.sin_len = sizeof mine, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	none_at.sin_addr.s_addr = htonl(INADDR_ANY);
	in = socket(AF_INET, SOCK_STREAM, 0);
	connect(in, (struct sockaddr *)&none_at, sizeof none_at);
	got = accept(lis, NULL, NULL);
	asked("after one to no address", 2, AF_INET, "127.0.0.1");
	close(got), close(in);
	in = socket(AF_INET, SOCK_STREAM, 0);
	bind(in, (struct sockaddr *)&mine, sizeof mine);
	connect(in, (struct sockaddr *)&a, sizeof a);
	got = accept(lis, NULL, NULL);
	asked("after one from a socket bound to 127.0.0.1", 2, AF_INET, "127.0.0.1");
	close(got), close(in), close(lis);
	connect(out, (struct sockaddr *)&a, sizeof a);
	close(out);
	asked("after one that was refused", 2, AF_INET, "127.0.0.1");

	// How much it holds of answers not yet received.
	int room = 300, waits = -1;
	printf("told to hold 300: %s, and holds %d", said(setsockopt(control, SOL_SOCKET, SO_RCVBUF, &room, sizeof room)), option(SO_RCVBUF));
	fcntl(control, F_SETFL, O_NONBLOCK);
	int went = 0;
	long sent = 0;
	for (; went < 40 && (sent = send(control, &first, sizeof first, 0)) > 0; went++)
		;
	ioctl(control, FIONREAD, &waits);
	char small[20], whole[128];
	int unconnected = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
	printf("one that is not connected received from: %s; ", said(recv(unconnected, whole, sizeof whole, MSG_DONTWAIT)));
	close(unconnected);
	printf("; requests it takes with no answer received: %d, and then: %s; %d bytes wait, the first answer of %d; received into 20 bytes: %s", went, said(sent), waits, option(SO_NREAD), said(recv(control, small, sizeof small, 0)));
	int left = 0;
	while (recv(control, whole, sizeof whole, 0) > 0)
		left++;
	printf("; then %d more, and then: %s\n", left, said(recv(control, whole, sizeof whole, 0)));
	return 0;
}
