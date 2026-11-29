// TCP between sockets of the machine itself (127.0.0.1): one is bound, listens and accepts,
// another connects, and they talk, within a process and between two. It says what each call
// answers and what the ends are named, and never a port's number, which is the kernel's to
// choose. It prints the same natively on a Mac as under ipswrun.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *said(long r) {
	static char text[8][48];
	static int next;
	char *t = text[next++ % 8];
	snprintf(t, 48, "%s", r < 0 ? strerror(errno) : "done");
	return t;
}

static struct sockaddr_in here(int port) {
	struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	return a;
}

// named says an address: its length and family, where it is, and whether it has a port.
static const char *named(struct sockaddr_in *a, socklen_t len) {
	static char text[4][96];
	static int next;
	char *t = text[next++ % 4];
	snprintf(t, 96, "%u bytes, of length %d and family %d, at %s, with a port %d", len, a->sin_len, a->sin_family, inet_ntoa(a->sin_addr), a->sin_port != 0);
	return t;
}

static int port_of(int s) {
	struct sockaddr_in a = {0};
	socklen_t len = sizeof a;
	getsockname(s, (struct sockaddr *)&a, &len);
	return ntohs(a.sin_port);
}


// num says what a call answered: its number, or what went wrong.
static const char *num(long r) {
	static char text[8][48];
	static int next;
	char *t = text[next++ % 8];
	if (r < 0)
		snprintf(t, 48, "%s", strerror(errno));
	else
		snprintf(t, 48, "%ld", r);
	return t;
}

// polled says what poll answers of a socket asked about everything, at once.
static const char *polled(int s) {
	static char text[4][48];
	static int next;
	char *t = text[next++ % 4];
	struct pollfd p = {s, POLLIN | POLLOUT | POLLPRI, 0};
	int r = poll(&p, 1, 0);
	snprintf(t, 48, "%d%s%s%s%s%s", r, p.revents & POLLIN ? " in" : "", p.revents & POLLOUT ? " out" : "", p.revents & POLLPRI ? " pri" : "", p.revents & POLLHUP ? " hangup" : "", p.revents & (POLLERR | POLLNVAL) ? " wrong" : "");
	return t;
}

// arrived waits until something has come to a socket: what was sent to it, or the end.
static void arrived(int s) {
	struct pollfd p = {s, POLLIN, 0};
	poll(&p, 1, 5000);
}

// dropped waits until a socket's connection is no more, which is when it no longer says whom
// it is connected to.
static void dropped(int s) {
	for (int i = 0; i < 5000; i++) {
		struct sockaddr_in a;
		socklen_t len = sizeof a;
		if (getpeername(s, (struct sockaddr *)&a, &len))
			return;
		usleep(1000);
	}
}

static int wrong(int s) {
	int e = -1;
	socklen_t len = sizeof e;
	if (getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &len))
		return -1;
	return e;
}

static int option(int s, int which) {
	int v = -1;
	socklen_t len = sizeof v;
	if (getsockopt(s, SOL_SOCKET, which, &v, &len))
		return -1;
	return v;
}

// A listener for what follows, the port it has, and a connection made through it: the end
// that connected and the end that was accepted.
static int waiting, at, near, served;

static void connection(void) {
	struct sockaddr_in a = here(at);
	near = socket(AF_INET, SOCK_STREAM, 0);
	if (connect(near, (struct sockaddr *)&a, sizeof a) || (served = accept(waiting, NULL, NULL)) < 0) {
		perror("connection");
		_exit(9);
	}
}

static const char *peer(int s) {
	struct sockaddr_in a;
	socklen_t len = sizeof a;
	return said(getpeername(s, (struct sockaddr *)&a, &len));
}

// seen is what one of a kqueue's filters says of a socket, asked afresh.
static const char *seen(int s, int filter) {
	static char text[4][64];
	static int next;
	char *t = text[next++ % 4];
	struct kevent k, o;
	struct timespec none = {0, 0};
	int kq = kqueue();
	EV_SET(&k, s, filter, EV_ADD, 0, 0, 0);
	memset(&o, 0, sizeof o);
	int r = kevent(kq, &k, 1, &o, 1, &none);
	close(kq);
	if (r == 1)
		snprintf(t, 64, "%ld%s, with %x", (long)o.data, o.flags & EV_EOF ? " and the end" : "", o.fflags);
	else
		snprintf(t, 64, "nothing");
	return t;
}

// news is how many events a kqueue has, waiting for one for as long as it is told to, and
// whether the first is the end.
static const char *news(int kq, int wait) {
	static char text[4][32];
	static int next;
	char *t = text[next++ % 4];
	struct kevent o[2];
	struct timespec limit = {wait, 0};
	int r = kevent(kq, NULL, 0, o, 2, &limit);
	snprintf(t, 32, "%d%s", r, r > 0 && o[0].flags & EV_EOF ? " and the end" : "");
	return t;
}

static struct sockaddr_in every(int port) {
	struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_ANY)};
	return a;
}

// whose says a socket's own name, or that of the one it is connected to, and whether its
// port is the one given.
static const char *whose(int s, int other, int port) {
	static char text[4][64];
	static int next;
	char *t = text[next++ % 4];
	struct sockaddr_in a;
	socklen_t len = sizeof a;
	memset(&a, 0x55, sizeof a);
	if (other ? getpeername(s, (struct sockaddr *)&a, &len) : getsockname(s, (struct sockaddr *)&a, &len))
		snprintf(t, 64, "%s", strerror(errno));
	else
		snprintf(t, 64, "%s at %s port", inet_ntoa(a.sin_addr), ntohs(a.sin_port) == port ? "the" : "another");
	return t;
}

static int level_option(int s, int level, int which) {
	int v = -1;
	socklen_t len = sizeof v;
	if (getsockopt(s, level, which, &v, &len))
		return -errno;
	return v;
}

// connection_to makes a connection through a listener at a port.
static void connection_to(int listener, int port, int *one_end, int *other_end) {
	struct sockaddr_in a = here(port);
	*one_end = socket(AF_INET, SOCK_STREAM, 0);
	connect(*one_end, (struct sockaddr *)&a, sizeof a);
	*other_end = accept(listener, NULL, NULL);
}

// further is binding to every address of the machine, which sockets may be bound to a port
// that one has already, the options a program sets before it connects, and the calls that
// take an address a connection has no use for.
static void further(void) {
	char buf[64];
	struct sockaddr_in a;
	int one = 1;
	int wide = socket(AF_INET, SOCK_STREAM, 0);
	a = every(0);
	printf("bound to every address of the machine: %s", said(bind(wide, (struct sockaddr *)&a, sizeof a)));
	int port = port_of(wide);
	printf("; its name: %s; it listens: %s", whose(wide, 0, port), said(listen(wide, 4)));
	int in = socket(AF_INET, SOCK_STREAM, 0);
	a = here(port);
	printf("; connected to at 127.0.0.1: %s", said(connect(in, (struct sockaddr *)&a, sizeof a)));
	int got = accept(wide, NULL, NULL);
	printf("; the accepted end: %s, connected to %s", whose(got, 0, port), whose(got, 1, port));
	close(in), close(got);
	in = socket(AF_INET, SOCK_STREAM, 0);
	a = every(port);
	printf("; connected to at no address: %s, as %s to %s", said(connect(in, (struct sockaddr *)&a, sizeof a)), whose(in, 0, port), whose(in, 1, port));
	got = accept(wide, NULL, NULL);
	printf("; the accepted end: %s", whose(got, 0, port));
	close(in), close(got), close(wide);
	in = socket(AF_INET, SOCK_STREAM, 0);
	a = every(0);
	printf("; to no address and no port: %s\n", said(connect(in, (struct sockaddr *)&a, sizeof a)));
	close(in);

	// A second socket bound to a port a first has, each at every address or at 127.0.0.1, the
	// first listening or not: told nothing, the second told the address may be used again,
	// the second told the port may, and both told the port may.
	static const char *told[] = {"neither told anything", "the second told the address may be used again", "the second told the port may be used again", "both told the port may be used again"};
	for (int how = 0; how < 4; how++) {
		printf("%s:", told[how]);
		for (int listens = 0; listens < 2; listens++)
			for (int first = 0; first < 2; first++)
				for (int second = 0; second < 2; second++) {
					int x = socket(AF_INET, SOCK_STREAM, 0), y = socket(AF_INET, SOCK_STREAM, 0);
					if (how == 3)
						setsockopt(x, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
					if (how)
						setsockopt(y, SOL_SOCKET, how == 1 ? SO_REUSEADDR : SO_REUSEPORT, &one, sizeof one);
					a = first ? here(0) : every(0);
					bind(x, (struct sockaddr *)&a, sizeof a);
					if (listens)
						listen(x, 4);
					a = second ? here(port_of(x)) : every(port_of(x));
					printf(" %s%s then %s %s;", first ? "one" : "all", listens ? ", listening," : "", second ? "one" : "all", bind(y, (struct sockaddr *)&a, sizeof a) ? "no" : "yes");
					close(x), close(y);
				}
		printf("\n");
	}

	int s = socket(AF_INET, SOCK_STREAM, 0);
	printf("a socket's options at first: kept alive %d, after %d, every %d, %d times; the address used again %d, the port %d; no signal %d; sent at once %d; a segment of %d; whether it listens: %s", level_option(s, SOL_SOCKET, SO_KEEPALIVE), level_option(s, IPPROTO_TCP, TCP_KEEPALIVE), level_option(s, IPPROTO_TCP, TCP_KEEPINTVL), level_option(s, IPPROTO_TCP, TCP_KEEPCNT), level_option(s, SOL_SOCKET, SO_REUSEADDR), level_option(s, SOL_SOCKET, SO_REUSEPORT), level_option(s, SOL_SOCKET, SO_NOSIGPIPE), level_option(s, IPPROTO_TCP, TCP_NODELAY), level_option(s, IPPROTO_TCP, TCP_MAXSEG), level_option(s, SOL_SOCKET, SO_ACCEPTCONN) < 0 ? "not said" : "said");
	int sixty = 60, three = 3, five = 5;
	printf("; set: %s %s %s %s %s %s %s %s", said(setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &five, sizeof five)), said(setsockopt(s, IPPROTO_TCP, TCP_KEEPALIVE, &sixty, sizeof sixty)), said(setsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, &sixty, sizeof sixty)), said(setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, &three, sizeof three)), said(setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &five, sizeof five)), said(setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &five, sizeof five)), said(setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &five, sizeof five)), said(setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &five, sizeof five)));
	printf("; then: kept alive %d, after %d, every %d, %d times; the address used again %d, the port %d; no signal %d; sent at once %d", level_option(s, SOL_SOCKET, SO_KEEPALIVE), level_option(s, IPPROTO_TCP, TCP_KEEPALIVE), level_option(s, IPPROTO_TCP, TCP_KEEPINTVL), level_option(s, IPPROTO_TCP, TCP_KEEPCNT), level_option(s, SOL_SOCKET, SO_REUSEADDR), level_option(s, SOL_SOCKET, SO_REUSEPORT), level_option(s, SOL_SOCKET, SO_NOSIGPIPE), level_option(s, IPPROTO_TCP, TCP_NODELAY));
	int lis = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	bind(lis, (struct sockaddr *)&a, sizeof a);
	listen(lis, 4);
	port = port_of(lis);
	a = here(port);
	connect(s, (struct sockaddr *)&a, sizeof a);
	got = accept(lis, NULL, NULL);
	printf("; connected: kept alive %d, after %d, a segment of %d, %d waits to be sent; the accepted end kept alive: %s, %d\n", level_option(s, SOL_SOCKET, SO_KEEPALIVE), level_option(s, IPPROTO_TCP, TCP_KEEPALIVE), level_option(s, IPPROTO_TCP, TCP_MAXSEG), level_option(s, SOL_SOCKET, SO_NWRITE), said(setsockopt(got, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one)), level_option(got, SOL_SOCKET, SO_KEEPALIVE));

	// An address where a connection has no use for one, and reads and writes of nothing.
	printf("a read of nothing with nothing there: %ld", (long)read(s, buf, 0));
	write(got, "hello", 5);
	arrived(s);
	struct sockaddr_in from;
	socklen_t len = sizeof from;
	memset(&from, 0x55, sizeof from);
	long r = recvfrom(s, buf, 2, 0, (struct sockaddr *)&from, &len);
	printf("; with 5 there: %ld, a receive of nothing: %ld; received asking from whom: %ld, told in %u bytes, of family %d", (long)read(s, buf, 0), (long)recv(s, buf, 0, MSG_PEEK), r, len, from.sin_family);
	len = sizeof from;
	r = recvfrom(s, buf, 2, MSG_PEEK, (struct sockaddr *)&from, &len);
	printf("; looked at: %ld, in %u", r, len);
	a = here(1);
	printf("; sent to an address that is not the other's: %s; to one of 8 bytes: %s; nothing written: %ld", num(sendto(s, "x", 1, 0, (struct sockaddr *)&a, sizeof a)), num(sendto(s, "y", 1, 0, (struct sockaddr *)&a, 8)), (long)write(s, buf, 0));
	arrived(got);
	int fresh = socket(AF_INET, SOCK_STREAM, 0);
	a = here(port);
	printf("; which the other reads: %s; one connected to nobody: sent to an address: %s, a read of nothing: %s, a write of nothing: %s\n", num(read(got, buf, sizeof buf)), num(sendto(fresh, "x", 1, 0, (struct sockaddr *)&a, sizeof a)), num(read(fresh, buf, 0)), num(write(fresh, buf, 0)));
	close(s), close(got);

	// connectx, with nowhere to come from and nothing to send, is connect.
	s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(port);
	sa_endpoints_t ends = {.sae_dstaddr = (struct sockaddr *)&a, .sae_dstaddrlen = sizeof a}, none = {0};
	sae_connid_t which = 77;
	printf("connectx: %s, to %s", said(connectx(s, &ends, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, &which)), whose(s, 1, port));
	printf(", the connection %u; again: %s", which, said(connectx(s, &ends, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, NULL)));
	close(accept(lis, NULL, NULL));
	a = here(0);
	bind(fresh, (struct sockaddr *)&a, sizeof a);
	int nowhere = port_of(fresh);
	close(fresh), close(s);
	s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(nowhere);
	printf("; to a port nothing listens at: %s", said(connectx(s, &ends, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, NULL)));
	close(s), s = socket(AF_INET, SOCK_STREAM, 0);
	printf("; with nowhere to go: %s; with no word of where: %s", said(connectx(s, &none, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, NULL)), said(connectx(s, NULL, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, NULL)));
	fcntl(s, F_SETFL, O_NONBLOCK);
	a = here(port);
	printf("; not waiting: %s; of what is no socket: %s\n", said(connectx(s, &ends, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, NULL)), said(connectx(1, &ends, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, NULL)));
	arrived(lis);
	close(accept(lis, NULL, NULL));
	close(s);

	// What the end a listener is given has of the listener's options.
	int nine = 9;
	setsockopt(lis, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one), setsockopt(lis, IPPROTO_TCP, TCP_KEEPALIVE, &sixty, sizeof sixty), setsockopt(lis, IPPROTO_TCP, TCP_KEEPINTVL, &nine, sizeof nine), setsockopt(lis, IPPROTO_TCP, TCP_KEEPCNT, &three, sizeof three);
	setsockopt(lis, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one), setsockopt(lis, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one), setsockopt(lis, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
	s = socket(AF_INET, SOCK_STREAM, 0);
	a = every(0);
	bind(s, (struct sockaddr *)&a, sizeof a);
	int mine = port_of(s);
	a = here(port);
	connect(s, (struct sockaddr *)&a, sizeof a);
	got = accept(lis, NULL, NULL);
	printf("an end accepted by one that listens with options set: kept alive %d, after %d, every %d, %d times; the address used again %d, the port %d; sent at once %d", level_option(got, SOL_SOCKET, SO_KEEPALIVE), level_option(got, IPPROTO_TCP, TCP_KEEPALIVE), level_option(got, IPPROTO_TCP, TCP_KEEPINTVL), level_option(got, IPPROTO_TCP, TCP_KEEPCNT), level_option(got, SOL_SOCKET, SO_REUSEADDR), level_option(got, SOL_SOCKET, SO_REUSEPORT), level_option(got, IPPROTO_TCP, TCP_NODELAY));
	printf("; one bound to every address, once connected: %s", whose(s, 0, mine));

	// A second connection between the same two ports, a socket's own port, and what is
	// looked at first.
	int twin = socket(AF_INET, SOCK_STREAM, 0);
	setsockopt(twin, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	a = here(mine);
	printf("; another bound to its port, told the address may be used again: %s", said(bind(twin, (struct sockaddr *)&a, sizeof a)));
	a = here(port);
	printf(", and connected where it is: %s; whom that is then connected to: %s", said(connect(twin, (struct sockaddr *)&a, sizeof a)), whose(twin, 1, port));
	a = here(mine);
	printf("; to its own port: %s; a connected one connected again with an address of 8 bytes: %s", said(connect(twin, (struct sockaddr *)&a, sizeof a)), said(connect(s, (struct sockaddr *)&a, 8)));
	a = here(port);
	printf("; one that listens connected: %s; a connected one told to listen: %s\n", said(connect(lis, (struct sockaddr *)&a, sizeof a)), said(listen(s, 1)));
	close(twin);

	// A socket whose connection is no more has its port no longer, and takes no options.
	write(s, "x", 1);
	arrived(got);
	close(got);
	dropped(s);
	int after = socket(AF_INET, SOCK_STREAM, 0);
	a = here(mine);
	printf("one bound to the port of an open socket that was reset: %s", said(bind(after, (struct sockaddr *)&a, sizeof a)));
	close(after), close(s);
	connection_to(lis, port, &s, &got);
	shutdown(s, SHUT_WR);
	arrived(got);
	shutdown(got, SHUT_WR);
	arrived(s);
	printf("; one that has ended both ways told to keep alive: %s, to send at once: %s, to make no signal: %s; it is still kept alive %d\n", said(setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one)), said(setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one)), said(setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one)), level_option(s, SOL_SOCKET, SO_KEEPALIVE));
	close(s), close(got);

	// An address to send to is read, though it is not used; and connectx says which
	// connection whatever comes of it.
	connection_to(lis, port, &s, &got);
	a = here(port);
	printf("sent to an address of 1 byte: %s; of 300: %s; that is nowhere: %s; of 15: %s", num(sendto(s, "x", 1, 0, (struct sockaddr *)&a, 1)), num(sendto(s, "x", 1, 0, (struct sockaddr *)&a, 300)), num(sendto(s, "x", 1, 0, (struct sockaddr *)8, sizeof a)), num(sendto(s, "x", 1, 0, (struct sockaddr *)&a, 15)));
	fresh = socket(AF_INET, SOCK_STREAM, 0);
	printf("; by one connected to nobody, of 300: %s", num(sendto(fresh, "x", 1, 0, (struct sockaddr *)&a, 300)));
	which = 77;
	long r2 = connectx(s, &ends, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, &which);
	printf("; connectx of a connected one: %s, the connection %u", said(r2), which);
	a = here(nowhere), which = 77;
	r2 = connectx(fresh, &ends, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, &which);
	printf("; to a port nothing listens at: %s, the connection %u", said(r2), which);
	close(fresh), fresh = socket(AF_INET, SOCK_STREAM, 0);
	a = here(port), a.sin_family = 0, which = 77;
	r2 = connectx(fresh, &ends, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, &which);
	printf("; to an address of no family: %s, the connection %u", said(r2), which);
	printf("; a stream of a protocol that is no stream's: %s; of one there is not: %s\n", said(socket(AF_INET, SOCK_STREAM, IPPROTO_UDP)), said(socket(AF_INET, SOCK_STREAM, 256)));
	close(fresh), close(s), close(got), close(lis);
}

static double clock_now(void) {
	struct timeval t;
	gettimeofday(&t, NULL);
	return t.tv_sec + t.tv_usec / 1e6;
}

// third is an end that receives no more by its own word, a close told to linger, sends and
// receives that wait no longer than they were told, and a few options more.
static void third(void) {
	char buf[64];
	struct sockaddr_in a;
	struct stat st;
	int s, got, v;
	int lis = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	bind(lis, (struct sockaddr *)&a, sizeof a);
	listen(lis, 4);
	int port = port_of(lis);

	connection_to(lis, port, &s, &got);
	write(got, "abc", 3);
	arrived(s);
	v = -1;
	printf("an end with 3 unread says it receives no more: %s", said(shutdown(s, SHUT_RD)));
	ioctl(s, FIONREAD, &v);
	fstat(s, &st);
	printf("; %d wait; poll %s; a read: %s; again: %s; mode %o; whom it is connected to: %s; the other: poll %s", v, polled(s), num(read(s, buf, sizeof buf)), said(shutdown(s, SHUT_RD)), st.st_mode, whose(s, 1, port), polled(got));
	printf("; the other writes: %s", num(write(got, "hello", 5)));
	dropped(got);
	printf("; and then: its error %d, poll %s, a write: %s; the first: %d wait, a read: %s, a write: %s\n", wrong(got), polled(got), num(write(got, "x", 1)), (ioctl(s, FIONREAD, &v), v), num(read(s, buf, sizeof buf)), num(write(s, "y", 1)));
	close(s), close(got);

	connection_to(lis, port, &s, &got);
	printf("an end says it neither receives nor sends more: %s", said(shutdown(s, SHUT_RDWR)));
	fstat(s, &st);
	printf("; poll %s; a read: %s; a write: %s; mode %o; whom it is connected to: %s; again: %s; to send no more: %s", polled(s), num(read(s, buf, sizeof buf)), num(write(s, "x", 1)), st.st_mode, whose(s, 1, port), said(shutdown(s, SHUT_RDWR)), said(shutdown(s, SHUT_WR)));
	arrived(got);
	printf("; the other: poll %s, a read: %s, a write: %s", polled(got), num(read(got, buf, sizeof buf)), num(write(got, "hello", 5)));
	dropped(got);
	printf("; and then: its error %d, a write: %s\n", wrong(got), num(write(got, "x", 1)));
	close(s), close(got);

	// A close told to linger for no time resets the other; told to for some, it ends as any.
	struct linger wait = {1, 0}, said_back = {7, 7};
	socklen_t len = sizeof said_back;
	connection_to(lis, port, &s, &got);
	getsockopt(s, SOL_SOCKET, SO_LINGER, &said_back, &len);
	printf("a socket lingers at first: %d, %d, said in %u bytes; told to for no time: %s", said_back.l_onoff, said_back.l_linger, len, said(setsockopt(s, SOL_SOCKET, SO_LINGER, &wait, sizeof wait)));
	len = sizeof said_back;
	getsockopt(s, SOL_SOCKET, SO_LINGER, &said_back, &len);
	printf(", then: %d, %d; told in 4 bytes: %s; closed: %s", said_back.l_onoff != 0, said_back.l_linger, said(setsockopt(s, SOL_SOCKET, SO_LINGER, &wait, 4)), said(close(s)));
	dropped(got);
	printf("; the other: poll %s, a read: %s, again: %s, a write: %s", polled(got), num(read(got, buf, sizeof buf)), num(read(got, buf, sizeof buf)), num(write(got, "x", 1)));
	close(got);
	connection_to(lis, port, &s, &got);
	wait.l_linger = 5;
	setsockopt(s, SOL_SOCKET, SO_LINGER, &wait, sizeof wait);
	write(s, "abc", 3);
	close(s);
	arrived(got);
	printf("; one told to linger 5 seconds, closed with 3 sent: the other reads: %s, again: %s\n", num(read(got, buf, sizeof buf)), num(read(got, buf, sizeof buf)));
	close(got);

	// Sends and receives that wait no longer than they were told.
	struct timeval most = {0, 300000}, back = {7, 7};
	connection_to(lis, port, &s, &got);
	len = sizeof back;
	getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &back, &len);
	printf("a receive waits at first for %ld.%06d, said in %u bytes; told 0.3 seconds: %s", (long)back.tv_sec, (int)back.tv_usec, len, said(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &most, sizeof most)));
	len = sizeof back;
	getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &back, &len);
	double began = clock_now();
	long r = read(s, buf, sizeof buf);
	double took = clock_now() - began;
	printf(", then for %ld.%06d; a read with nothing there: %s, having waited %d", (long)back.tv_sec, (int)back.tv_usec, num(r), took > 0.25 && took < 5);
	write(got, "ab", 2);
	arrived(s);
	began = clock_now();
	r = recv(s, buf, 9, MSG_WAITALL);
	took = clock_now() - began;
	printf("; a wait for 9 with 2 there: %s, having waited %d, and then a read: %s", num(r), took > 0.25 && took < 5, num(recv(s, buf, 9, MSG_DONTWAIT)));
	printf("; a send told 0.3 seconds: %s", said(setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &most, sizeof most)));
	static char much[1 << 16];
	fcntl(s, F_SETFL, O_NONBLOCK);
	for (int quiet = 0; quiet < 50;) { // until nothing more has gone in for a while
		if (write(s, much, sizeof much) > 0)
			quiet = 0;
		else
			usleep(2000), quiet++;
	}
	fcntl(s, F_SETFL, 0);
	began = clock_now();
	r = write(s, much, sizeof much);
	took = clock_now() - began;
	printf("; a write once no more goes in: %s, having waited %d", num(r), took > 0.25 && took < 5);
	most.tv_sec = -1;
	printf("; told a time before now: %s", said(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &most, sizeof most)));
	most.tv_sec = 0, most.tv_usec = 2000000;
	printf("; with 2000000 millionths: %s; in 8 bytes: %s\n", said(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &most, sizeof most)), said(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &most, 8)));
	close(s), close(got);

	// How a socket's lingering is kept, and a wait for more than a socket holds.
	connection_to(lis, port, &s, &got);
	struct linger odd = {5, 3};
	setsockopt(s, SOL_SOCKET, SO_LINGER, &odd, sizeof odd);
	len = sizeof said_back;
	getsockopt(s, SOL_SOCKET, SO_LINGER, &said_back, &len);
	printf("told to linger 5, 3 it says %d, %d", said_back.l_onoff, said_back.l_linger);
	odd.l_onoff = 1, odd.l_linger = 32768;
	printf("; for 32768: %s", said(setsockopt(s, SOL_SOCKET, SO_LINGER, &odd, sizeof odd)));
	odd.l_linger = -1;
	printf("; for less than none: %s", said(setsockopt(s, SOL_SOCKET, SO_LINGER, &odd, sizeof odd)));
	odd.l_onoff = 0, odd.l_linger = 65536 + 7;
	setsockopt(s, SOL_SOCKET, SO_LINGER, &odd, sizeof odd);
	len = sizeof said_back;
	getsockopt(s, SOL_SOCKET, SO_LINGER, &said_back, &len);
	printf("; not to, for 65543: %d, %d", said_back.l_onoff, said_back.l_linger);
	most.tv_sec = 0, most.tv_usec = 300000;
	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &most, sizeof most);
	write(got, "ab", 2);
	arrived(s);
	static char wide[1 << 20];
	began = clock_now();
	r = recv(s, wide, sizeof wide, MSG_WAITALL);
	took = clock_now() - began;
	printf("; a wait of 0.3 seconds at most for 1 MB with 2 there: %s, having waited %d, and then a read: %s", num(r), took > 0.25 && took < 5, num(recv(s, buf, 9, MSG_DONTWAIT)));
	printf("; both ways shut of one that sends no more: %s, %s; then a read: %s", said(shutdown(s, SHUT_WR)), said(shutdown(s, SHUT_RDWR)), num(read(s, buf, sizeof buf)));
	a = here(1);
	struct iovec one_byte = {"x", 1};
	struct msghdr nowhere = {.msg_name = (void *)8, .msg_namelen = sizeof a, .msg_iov = &one_byte, .msg_iovlen = 1}, unsized = {.msg_name = &a, .msg_namelen = 0, .msg_iov = &one_byte, .msg_iovlen = 1};
	printf("; the other sends a message with a name that is nowhere: %s; of no length: %s\n", num(sendmsg(got, &nowhere, 0)), num(sendmsg(got, &unsized, 0)));
	close(s), close(got);

	// What the end a listener is given has of these, and a few options more.
	wait.l_linger = 4, most.tv_usec = 300000;
	setsockopt(lis, SOL_SOCKET, SO_LINGER, &wait, sizeof wait), setsockopt(lis, SOL_SOCKET, SO_RCVTIMEO, &most, sizeof most), setsockopt(lis, SOL_SOCKET, SO_SNDTIMEO, &most, sizeof most);
	connection_to(lis, port, &s, &got);
	len = sizeof said_back;
	getsockopt(got, SOL_SOCKET, SO_LINGER, &said_back, &len);
	len = sizeof back;
	getsockopt(got, SOL_SOCKET, SO_RCVTIMEO, &back, &len);
	printf("an end accepted by one that listens told to linger and to wait no longer: lingers %d, %d; a receive waits for %ld.%06d", said_back.l_onoff != 0, said_back.l_linger, (long)back.tv_sec, (int)back.tv_usec);
	close(s), close(got);
	wait.l_linger = 0;
	setsockopt(lis, SOL_SOCKET, SO_LINGER, &wait, sizeof wait), setsockopt(lis, IPPROTO_IP, IP_TOS, &(int){16}, sizeof(int));
	connection_to(lis, port, &s, &got);
	len = sizeof said_back;
	getsockopt(got, SOL_SOCKET, SO_LINGER, &said_back, &len);
	int kind = level_option(got, IPPROTO_IP, IP_TOS);
	close(got);
	arrived(s);
	printf("; by one told to linger for no time: lingers %d, %d, of the kind of service %d, and closed, the other reads: %s", said_back.l_onoff, said_back.l_linger, kind, num(read(s, buf, sizeof buf)));
	close(s);
	connection_to(lis, port, &s, &got);
	len = sizeof back;
	getsockopt(got, SOL_SOCKET, SO_SNDTIMEO, &back, &len);
	int sixteen = 16, none = 0, more = 7201, less = -5, wrong_kind = 256;
	char options[44];
	printf(", a send for %ld.%06d; the kind of service set to 16: %s, said back: %d", (long)back.tv_sec, (int)back.tv_usec, said(setsockopt(s, IPPROTO_IP, IP_TOS, &sixteen, sizeof sixteen)), level_option(s, IPPROTO_IP, IP_TOS));
	len = sizeof options;
	r = getsockopt(got, IPPROTO_IP, IP_OPTIONS, options, &len);
	printf("; the options of its packets: %s, %u bytes of them; asked after 0 seconds whether the other is there: %s, said back: %d", said(r), len, said(setsockopt(s, IPPROTO_TCP, TCP_KEEPALIVE, &none, sizeof none)), level_option(s, IPPROTO_TCP, TCP_KEEPALIVE));
	printf("; after 7201: %s, said back: %d; after less than none: %s", said(setsockopt(s, IPPROTO_TCP, TCP_KEEPALIVE, &more, sizeof more)), level_option(s, IPPROTO_TCP, TCP_KEEPALIVE), said(setsockopt(s, IPPROTO_TCP, TCP_KEEPALIVE, &less, sizeof less)));
	a = here(1);
	struct iovec piece = {"x", 1};
	struct msghdr named = {.msg_name = &a, .msg_namelen = sizeof a, .msg_iov = &piece, .msg_iovlen = 1};
	printf("; a message sent with a name: %s; the kind of service set to 256: %s; asked less than no times: %s\n", num(sendmsg(s, &named, 0)), said(setsockopt(s, IPPROTO_IP, IP_TOS, &wrong_kind, sizeof wrong_kind)), said(setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, &less, sizeof less)));
	close(s), close(got), close(lis);
}

// more is what a connection does when an end of it is closed, sends no more or is reset, what
// a socket whose connection was refused is, and what ports stay taken.
static void more(void) {
	char buf[64];
	struct sockaddr_in a;
	struct stat st;
	int v, one = 1;
	signal(SIGPIPE, SIG_IGN);
	waiting = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	if (bind(waiting, (struct sockaddr *)&a, sizeof a) || listen(waiting, 16)) {
		perror("listener");
		_exit(9);
	}
	at = port_of(waiting);

	connection();
	close(served);
	arrived(near);
	printf("the other end closed: poll %s; whom it is connected to: %s; a read: %s", polled(near), peer(near), num(read(near, buf, sizeof buf)));
	printf("; set to send at once: %s; to receive no more: %s", said(setsockopt(near, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one)), said(shutdown(near, SHUT_RDWR)));
	printf("; a write: %s", num(write(near, "x", 1)));
	dropped(near);
	printf("; poll %s; another: %s; a read: %s; again: %s; its error: %d", polled(near), num(write(near, "x", 1)), num(read(near, buf, sizeof buf)), num(read(near, buf, sizeof buf)), wrong(near));
	printf("; whom it is connected to: %s; its name has a port still: %d\n", peer(near), port_of(near) != 0);
	close(near);

	connection();
	close(served);
	arrived(near);
	printf("the other end closed, and this one says it sends no more: %s; again: %s; whom it is connected to: %s\n", said(shutdown(near, SHUT_WR)), said(shutdown(near, SHUT_WR)), peer(near));
	close(near);

	connection();
	write(near, "hello", 5);
	arrived(served);
	write(served, "abc", 3);
	arrived(near);
	close(served);
	dropped(near);
	v = -1;
	ioctl(near, FIONREAD, &v);
	printf("the other end closed with something unread: poll %s; %d wait; a read: %s; again: %s; again: %s; a write: %s\n", polled(near), v, num(read(near, buf, sizeof buf)), num(read(near, buf, sizeof buf)), num(read(near, buf, sizeof buf)), num(write(near, "x", 1)));
	close(near);
	connection();
	write(near, "x", 1);
	arrived(served);
	close(served);
	dropped(near);
	printf("and with its error asked for first: %d; again: %d; a read: %s\n", wrong(near), wrong(near), num(read(near, buf, sizeof buf)));
	close(near);

	connection();
	printf("an end says it sends no more: %s; again: %s; a write: %s; poll %s", said(shutdown(near, SHUT_WR)), said(shutdown(near, SHUT_WR)), num(write(near, "x", 1)), polled(near));
	arrived(served);
	printf("; the other: poll %s; a read: %s; to receive no more: %s; it writes: %s", polled(served), num(read(served, buf, sizeof buf)), said(shutdown(served, SHUT_RD)), num(write(served, "y", 1)));
	arrived(near);
	printf(", read as: %s\n", num(read(near, buf, sizeof buf)));
	close(near), close(served);

	// A process that writes twice to an end whose other is closed is ended by the second
	// write, unless the socket was told to make no signal.
	for (int quiet = 0; quiet < 2; quiet++) {
		connection();
		close(served);
		arrived(near);
		pid_t child = fork();
		if (!child) {
			signal(SIGPIPE, SIG_DFL);
			if (quiet && setsockopt(near, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one))
				_exit(8);
			if (write(near, "x", 1) != 1)
				_exit(7);
			dropped(near);
			_exit(write(near, "x", 1) < 0 && errno == EPIPE ? 40 : 6);
		}
		int status;
		waitpid(child, &status, 0);
		if (quiet)
			printf("; told to make no signal, it ends with %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status));
		else
			printf("a process that writes twice to an end whose other is closed ends by the signal %d", WIFSIGNALED(status) ? WTERMSIG(status) : -1);
		close(near);
	}

	int fresh = socket(AF_INET, SOCK_STREAM, 0);
	printf("a socket connected to nobody: a read: %s; a write: %s; poll %s; to send no more: %s; a kqueue: %s to read, %s to write", num(read(fresh, buf, sizeof buf)), num(write(fresh, "x", 1)), polled(fresh), said(shutdown(fresh, SHUT_WR)), seen(fresh, EVFILT_READ), seen(fresh, EVFILT_WRITE));
	printf("; one that listens: a read: %s; a write: %s; poll %s; to send no more: %s\n", num(read(waiting, buf, sizeof buf)), num(write(waiting, "x", 1)), polled(waiting), said(shutdown(waiting, SHUT_WR)));

	int gone = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	bind(gone, (struct sockaddr *)&a, sizeof a);
	int nowhere = port_of(gone);
	close(gone);
	int refused = socket(AF_INET, SOCK_STREAM, 0);
	a = here(nowhere);
	printf("a connection refused: %s; its error: %d; poll %s; a read: %s; a write: %s; without the signal: %s", said(connect(refused, (struct sockaddr *)&a, sizeof a)), wrong(refused), polled(refused), num(read(refused, buf, sizeof buf)), num(write(refused, "x", 1)), num(send(refused, "x", 1, MSG_NOSIGNAL)));
	a = here(at);
	printf("; whom it is connected to: %s; its name has a port: %d; connected again, to one that listens: %s; it listens: %s", peer(refused), port_of(refused) != 0, said(connect(refused, (struct sockaddr *)&a, sizeof a)), said(listen(refused, 1)));
	printf("; a kqueue: %s to read, %s to write\n", seen(refused, EVFILT_READ), seen(refused, EVFILT_WRITE));
	close(refused);

	int hasty = socket(AF_INET, SOCK_STREAM, 0);
	fcntl(hasty, F_SETFL, O_NONBLOCK);
	a = here(at);
	printf("one that does not wait connects: %s", said(connect(hasty, (struct sockaddr *)&a, sizeof a)));
	struct pollfd out = {hasty, POLLOUT, 0};
	poll(&out, 1, 5000);
	printf("; poll %s; its error: %d; again: %s", polled(hasty), wrong(hasty), said(connect(hasty, (struct sockaddr *)&a, sizeof a)));
	close(accept(waiting, NULL, NULL));
	close(hasty);
	hasty = socket(AF_INET, SOCK_STREAM, 0);
	fcntl(hasty, F_SETFL, O_NONBLOCK);
	a = here(nowhere);
	printf("; to nothing: %s", said(connect(hasty, (struct sockaddr *)&a, sizeof a)));
	arrived(hasty);
	printf("; poll %s; its error: %d; again: %d", polled(hasty), wrong(hasty), wrong(hasty));
	fcntl(waiting, F_SETFL, O_NONBLOCK);
	printf("; an accept that does not wait, with nobody there: %s\n", said(accept(waiting, NULL, NULL)));
	fcntl(waiting, F_SETFL, 0);
	close(hasty);

	int s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	printf("connected to the port 0: %s", said(connect(s, (struct sockaddr *)&a, sizeof a)));
	close(s), s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0), a.sin_family = 0;
	printf("; bound to an address of no family: %s", said(bind(s, (struct sockaddr *)&a, sizeof a)));
	close(s), s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0), a.sin_len = 0;
	printf("; that says it has no length: %s", said(bind(s, (struct sockaddr *)&a, sizeof a)));
	close(s), s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	printf("; of 8 bytes: %s", said(bind(s, (struct sockaddr *)&a, 8)));
	char wide[32] = {0};
	memcpy(wide, &a, sizeof a);
	printf("; of 32: %s", said(bind(s, (struct sockaddr *)wide, sizeof wide)));
	a = here(at), a.sin_family = 0;
	printf("; connected to one of no family: %s", said(connect(s, (struct sockaddr *)&a, sizeof a)));
	close(accept(waiting, NULL, NULL));
	close(s), s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(at);
	printf("; to one of 8 bytes: %s\n", said(connect(s, (struct sockaddr *)&a, 8)));
	close(s);

	// Which ports stay taken.
	int lone = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	bind(lone, (struct sockaddr *)&a, sizeof a);
	listen(lone, 4);
	int its = port_of(lone);
	close(lone);
	s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(its);
	printf("bound to the port of one that listened, had nobody and is closed: %s", said(bind(s, (struct sockaddr *)&a, sizeof a)));
	close(s);
	lone = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	bind(lone, (struct sockaddr *)&a, sizeof a);
	listen(lone, 4);
	its = port_of(lone);
	int from = socket(AF_INET, SOCK_STREAM, 0), mine = socket(AF_INET, SOCK_STREAM, 0);
	a = here(0);
	bind(from, (struct sockaddr *)&a, sizeof a);
	int chosen = port_of(from);
	a = here(its);
	printf("; one with a port of its own connects: %s, and keeps it: %d", said(connect(from, (struct sockaddr *)&a, sizeof a)), port_of(from) == chosen);
	int taken = accept(lone, NULL, NULL);
	close(lone);
	s = socket(AF_INET, SOCK_STREAM, 0);
	a = here(its);
	printf("; to the port of one that is closed while an end it accepted is open: %s", said(bind(s, (struct sockaddr *)&a, sizeof a)));
	a = here(chosen);
	printf("; to that of the end that connected: %s", said(bind(s, (struct sockaddr *)&a, sizeof a)));
	close(taken);
	arrived(from);
	close(from);
	a = here(its);
	printf("; once both are closed, the accepted one first, to its port: %s", said(bind(s, (struct sockaddr *)&a, sizeof a)));
	printf("; one told the address may be used again: %s, %s\n", said(setsockopt(mine, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one)), said(bind(mine, (struct sockaddr *)&a, sizeof a)));
	close(s), close(mine);

	int unnamed = socket(AF_INET, SOCK_STREAM, 0);
	listen(unnamed, 4);
	socklen_t len = sizeof a;
	memset(&a, 0x55, sizeof a);
	getsockname(unnamed, (struct sockaddr *)&a, &len);
	printf("one that listens with no name of its own is named: %s", named(&a, len));
	s = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in to = here(port_of(unnamed));
	connect(s, (struct sockaddr *)&to, sizeof to);
	int end = accept(unnamed, NULL, NULL);
	len = sizeof a, memset(&a, 0x55, sizeof a);
	getsockname(end, (struct sockaddr *)&a, &len);
	printf("; the end it accepts: %s", named(&a, len));
	len = sizeof a, memset(&a, 0x55, sizeof a);
	getpeername(s, (struct sockaddr *)&a, &len);
	printf("; whom the other is connected to: %s\n", named(&a, len));
	close(s), close(end), close(unnamed);

	connection();
	fstat(near, &st);
	v = -1;
	printf("a connected socket is: mode %o, %lld long, of device %d and number %llu, with blocks of %d; it holds %d to send and %d to receive, wants room for %d and takes %d; at a mark: %s %d", st.st_mode, (long long)st.st_size, (int)st.st_dev, (unsigned long long)st.st_ino, (int)st.st_blksize, option(near, SO_SNDBUF), option(near, SO_RCVBUF), option(near, SO_SNDLOWAT), option(near, SO_RCVLOWAT), said(ioctl(near, SIOCATMARK, &v)), v);
	write(served, "hello", 5);
	arrived(near);
	fstat(near, &st);
	v = -1;
	ioctl(near, FIONREAD, &v);
	printf("; with 5 to read: %lld long, %d and %d wait", (long long)st.st_size, v, option(near, SO_NREAD));
	close(served);
	arrived(near);
	fstat(near, &st);
	printf("; the other closed: mode %o", st.st_mode);
	fstat(waiting, &st);
	printf("; one that listens: mode %o, with blocks of %d, holding %d and %d", st.st_mode, (int)st.st_blksize, option(waiting, SO_SNDBUF), option(waiting, SO_RCVBUF));
	fstat(fresh, &st);
	printf("; one connected to nobody: mode %o, with blocks of %d, holding %d and %d\n", st.st_mode, (int)st.st_blksize, option(fresh, SO_SNDBUF), option(fresh, SO_RCVBUF));
	close(near), close(fresh);

	connection();
	printf("a kqueue says of a connected socket: %s to write", seen(near, EVFILT_WRITE));
	write(served, "abc", 3);
	shutdown(served, SHUT_WR);
	arrived(near);
	read(near, buf, 1);
	arrived(near);
	printf("; the other having written 3, of which 1 is read, and sending no more: %s to read, %s to write", seen(near, EVFILT_READ), seen(near, EVFILT_WRITE));
	close(served);
	printf("; and closed: %s to read, %s to write; of one that listens with nobody waiting: %s", seen(near, EVFILT_READ), seen(near, EVFILT_WRITE), seen(waiting, EVFILT_READ));
	close(near);
	near = socket(AF_INET, SOCK_STREAM, 0);
	a = here(at);
	connect(near, (struct sockaddr *)&a, sizeof a);
	arrived(waiting);
	printf("; with one: %s\n", seen(waiting, EVFILT_READ));
	served = accept(waiting, NULL, NULL);

	// A descriptor sent beside a byte goes nowhere.
	char beside[CMSG_SPACE(sizeof(int))], room[64];
	memset(beside, 0, sizeof beside);
	struct iovec piece = {"x", 1}, into = {buf, 8};
	struct msghdr sent = {.msg_iov = &piece, .msg_iovlen = 1, .msg_control = beside, .msg_controllen = sizeof beside};
	struct msghdr got = {.msg_iov = &into, .msg_iovlen = 1, .msg_control = room, .msg_controllen = sizeof room};
	struct cmsghdr *h = CMSG_FIRSTHDR(&sent);
	h->cmsg_level = SOL_SOCKET, h->cmsg_type = SCM_RIGHTS, h->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(h), &one, sizeof one);
	printf("a byte sent with a descriptor beside it: %s", num(sendmsg(near, &sent, 0)));
	arrived(served);
	long r = recvmsg(served, &got, 0);
	printf("; received: %s, with %d beside it, marked %x; a send of nothing: %s\n", num(r), (int)got.msg_controllen, got.msg_flags, num(send(near, "", 0, 0)));

	// More than fits: a write that does not wait takes what the two ends hold, and can be
	// written again once the other has read it.
	static char big[65536];
	printf("a write of 65536 with nobody reading: %s", num(write(near, big, sizeof big)));
	long back = 0;
	while (back < (long)sizeof big && (r = read(served, big, sizeof big)) > 0)
		back += r;
	printf(", read back: %ld", back);
	fcntl(near, F_SETFL, O_NONBLOCK);
	long total = 0;
	for (int quiet = 0; quiet < 50;) { // until nothing more has gone in for a while
		if ((r = write(near, big, sizeof big)) > 0)
			total += r, quiet = 0;
		else
			usleep(2000), quiet++;
	}
	printf("; one that does not wait takes more than it says it holds: %d, and then: %s; poll %s", total > option(near, SO_SNDBUF), num(write(near, big, sizeof big)), polled(near));
	back = 0;
	while (back < total && (r = read(served, big, sizeof big)) > 0)
		back += r;
	out.fd = near;
	poll(&out, 1, 5000);
	printf("; the other having read all of it: %d; poll %s\n", back == total, polled(near));
	close(near), close(served);

	// What a socket is said to be once it has ended one way, both ways, or was reset.
	connection();
	shutdown(near, SHUT_WR);
	fstat(near, &st);
	printf("one that sends no more: mode %o", st.st_mode);
	arrived(served);
	fstat(served, &st);
	printf("; the other, with nothing unread: mode %o; whom one that listens is connected to: %s", st.st_mode, peer(waiting));
	shutdown(served, SHUT_WR);
	arrived(near);
	fstat(near, &st);
	printf("; both having ended: mode %o; whom the first to end is connected to: %s; the second: %s\n", st.st_mode, peer(near), peer(served));
	close(near), close(served);
	refused = socket(AF_INET, SOCK_STREAM, 0);
	a = here(nowhere);
	connect(refused, (struct sockaddr *)&a, sizeof a);
	fstat(refused, &st);
	printf("one whose connection was refused: mode %o, with blocks of %d, holding %d and %d", st.st_mode, (int)st.st_blksize, option(refused, SO_SNDBUF), option(refused, SO_RCVBUF));
	close(refused);
	refused = socket(AF_INET, SOCK_STREAM, 0);
	fcntl(refused, F_SETFL, O_NONBLOCK);
	connect(refused, (struct sockaddr *)&a, sizeof a);
	arrived(refused);
	printf("; and did not wait: a kqueue: %s to read, %s to write; its error: %d; then: %s to read\n", seen(refused, EVFILT_READ), seen(refused, EVFILT_WRITE), wrong(refused), seen(refused, EVFILT_READ));
	close(refused);
	connection();
	write(near, "x", 1);
	arrived(served);
	write(served, "abc", 3);
	arrived(near);
	close(served);
	dropped(near);
	fstat(near, &st);
	printf("one that was reset, with 3 unread: mode %o; a kqueue: %s to read; told its address may be used again: %s", st.st_mode, seen(near, EVFILT_READ), said(setsockopt(near, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one)));
	printf("; read: %s; a look: %s; again: %s; mode %o; a read: %s; a look: %s; a kqueue: %s to read\n", num(read(near, buf, sizeof buf)), num(recv(near, buf, sizeof buf, MSG_PEEK)), num(recv(near, buf, sizeof buf, MSG_PEEK)), (fstat(near, &st), st.st_mode), num(read(near, buf, sizeof buf)), num(recv(near, buf, sizeof buf, MSG_PEEK)), seen(near, EVFILT_READ));
	close(near);

	// A look at what waits says in the message that it was one.
	connection();
	write(served, "hello", 5);
	arrived(near);
	struct iovec where = {buf, 8};
	struct msghdr looked = {.msg_iov = &where, .msg_iovlen = 1};
	long seenof = recvmsg(near, &looked, MSG_PEEK);
	printf("a look at 5 that wait: %s, marked %x", num(seenof), looked.msg_flags);
	seenof = recvmsg(near, &looked, MSG_PEEK | MSG_DONTWAIT);
	printf("; one that is not to wait: %s, marked %x", num(seenof), looked.msg_flags);
	seenof = recvmsg(near, &looked, 0);
	printf("; a receive: %s, marked %x\n", num(seenof), looked.msg_flags);
	close(near), close(served);

	// A write that waits for room, of which some has gone, when the other closes with it unread.
	connection();
	pid_t writer = fork();
	if (!writer) {
		static char much[4 << 20];
		signal(SIGPIPE, SIG_DFL);
		close(served);
		long done = write(near, much, sizeof much);
		_exit(done < 0 && errno == EPIPE ? 41 : 42);
	}
	close(near);
	for (int still = 0, had = -1; still < 100;) { // until no more of it has come for a while: the writer waits
		v = 0;
		ioctl(served, FIONREAD, &v);
		still = v == had && v > 0 ? still + 1 : 0;
		had = v;
		usleep(2000);
	}
	close(served);
	int how;
	waitpid(writer, &how, 0);
	printf("a process waiting to write 4 MB, when the other closes with what came of it unread, ends by the signal %d\n", WIFSIGNALED(how) ? WTERMSIG(how) : -WEXITSTATUS(how));

	// A kqueue told only what is new: what is ready when the watch is made, and then what
	// comes, and that there is room again once what the socket wrote has gone over.
	connection();
	int towrite = kqueue(), toread = kqueue();
	struct kevent watch;
	EV_SET(&watch, near, EVFILT_WRITE, EV_ADD | EV_CLEAR, 0, 0, NULL);
	kevent(towrite, &watch, 1, NULL, 0, NULL);
	EV_SET(&watch, near, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	kevent(toread, &watch, 1, NULL, 0, NULL);
	printf("a kqueue told only what is new of a connected socket, to write: %s; again: %s; to read: %s", news(towrite, 5), news(towrite, 0), news(toread, 0));
	write(near, "x", 1);
	printf("; it writes 1, to write: %s", news(towrite, 5));
	write(served, "abc", 3);
	printf("; 3 written to it, to read: %s; again: %s", news(toread, 5), news(toread, 0));
	read(near, buf, 1);
	printf("; 1 of them read: %s", news(toread, 0));
	close(served);
	printf("; the other closed with 1 unread, to read: %s, to write: %s\n", news(toread, 5), news(towrite, 5));
	close(near), close(towrite), close(toread);

	// Ends that were never accepted.
	near = socket(AF_INET, SOCK_STREAM, 0);
	a = here(at);
	connect(near, (struct sockaddr *)&a, sizeof a);
	write(near, "hi", 2);
	close(near);
	arrived(waiting);
	len = sizeof a, memset(&a, 0x55, sizeof a);
	served = accept(waiting, (struct sockaddr *)&a, &len);
	arrived(served);
	printf("one that connected, wrote 2 and closed is accepted: %s, from %s; read: %s; again: %s; written to: %s", said(served), named(&a, len), num(read(served, buf, sizeof buf)), num(read(served, buf, sizeof buf)), num(write(served, "x", 1)));
	close(served);
	near = socket(AF_INET, SOCK_STREAM, 0);
	a = here(at);
	connect(near, (struct sockaddr *)&a, sizeof a);
	close(waiting);
	dropped(near);
	printf("; one that listens closed before it accepts: poll %s; a read: %s; a write: %s\n", polled(near), num(read(near, buf, sizeof buf)), num(write(near, "x", 1)));
	close(near);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	struct sockaddr_in a, b;
	socklen_t len;
	int listener = socket(AF_INET, SOCK_STREAM, 0);
	printf("a socket: %s", said(listener));
	len = sizeof a, memset(&a, 0x55, sizeof a);
	int r = getsockname(listener, (struct sockaddr *)&a, &len);
	printf("; its name before it has one: %s, %s", said(r), named(&a, len));
	len = sizeof a;
	printf("; whom it is connected to: %s\n", said(getpeername(listener, (struct sockaddr *)&a, &len)));
	a = here(0);
	printf("bound to this machine, at a port of the kernel's choosing: %s", said(bind(listener, (struct sockaddr *)&a, sizeof a)));
	len = sizeof a, memset(&a, 0x55, sizeof a);
	r = getsockname(listener, (struct sockaddr *)&a, &len);
	printf("; its name: %s, %s; bound again: ", said(r), named(&a, len));
	b = here(0);
	printf("%s\n", said(bind(listener, (struct sockaddr *)&b, sizeof b)));
	int port = port_of(listener);

	int other = socket(AF_INET, SOCK_STREAM, 0);
	b = here(port);
	printf("another bound to the same port: %s", said(bind(other, (struct sockaddr *)&b, sizeof b)));
	b.sin_addr.s_addr = inet_addr("192.0.2.1");
	b.sin_port = 0;
	printf("; to an address that is not this machine's: %s", said(bind(other, (struct sockaddr *)&b, sizeof b)));
	printf("\n");
	close(other);

	printf("it accepts before it listens: %s", said(accept(listener, NULL, NULL)));
	printf("; it listens: %s; again: %s\n", said(listen(listener, 5)), said(listen(listener, 5)));

	int client = socket(AF_INET, SOCK_STREAM, 0);
	b = here(port);
	printf("another connects: %s", said(connect(client, (struct sockaddr *)&b, sizeof b)));
	printf("; again: %s", said(connect(client, (struct sockaddr *)&b, sizeof b)));
	len = sizeof a, memset(&a, 0x55, sizeof a);
	r = getpeername(client, (struct sockaddr *)&a, &len);
	printf("; whom it is connected to: %s, %s, the port it asked for %d", said(r), named(&a, len), ntohs(a.sin_port) == port);
	len = sizeof a, memset(&a, 0x55, sizeof a);
	r = getsockname(client, (struct sockaddr *)&a, &len);
	int client_port = ntohs(a.sin_port);
	printf("; its own name: %s, %s, another port %d\n", said(r), named(&a, len), client_port != port);
	len = sizeof a, memset(&a, 0x55, sizeof a);
	int served = accept(listener, (struct sockaddr *)&a, &len);
	printf("it is accepted: %s, from %s, the connecting one's port %d", said(served), named(&a, len), ntohs(a.sin_port) == client_port);
	len = sizeof a, memset(&a, 0x55, sizeof a);
	getsockname(served, (struct sockaddr *)&a, &len);
	printf("; the accepted end's name: %s, the listener's port %d\n", named(&a, len), ntohs(a.sin_port) == port);

	char buf[64] = "";
	printf("the connecting end writes: %ld", (long)write(client, "hello", 5));
	printf("; the accepted end reads: %ld \"%s\"", (long)read(served, buf, sizeof buf - 1), buf);
	printf("; it answers: %ld", (long)send(served, "and back", 8, 0));
	memset(buf, 0, sizeof buf);
	printf("; which is read: %ld \"%s\"\n", (long)recv(client, buf, sizeof buf - 1, 0), buf);
	int type = 0, error = 99, nodelay = 99;
	socklen_t size = sizeof type;
	r = getsockopt(client, SOL_SOCKET, SO_TYPE, &type, &size);
	printf("its kind: %s, %d", said(r), type);
	size = sizeof error;
	r = getsockopt(client, SOL_SOCKET, SO_ERROR, &error, &size);
	printf("; its error: %s, %d", said(r), error);
	int one = 1;
	printf("; set to send at once: %s", said(setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one)));
	size = sizeof nodelay;
	r = getsockopt(client, IPPROTO_TCP, TCP_NODELAY, &nodelay, &size);
	printf(", read back: %s, %d\n", said(r), nodelay != 0);
	printf("the connecting end says it sends no more: %s", said(shutdown(client, SHUT_WR)));
	printf("; the accepted end reads: %ld", (long)read(served, buf, sizeof buf));
	printf("; and still writes: %ld", (long)write(served, "last", 4));
	memset(buf, 0, sizeof buf);
	printf(", read as: %ld \"%s\"", (long)read(client, buf, sizeof buf - 1), buf);
	close(served);
	printf("; the accepted end closed, the other reads: %ld\n", (long)read(client, buf, sizeof buf));
	close(client);

	// Another process connects.
	pid_t child = fork();
	if (!child) {
		int s = socket(AF_INET, SOCK_STREAM, 0);
		b = here(port);
		if (connect(s, (struct sockaddr *)&b, sizeof b))
			_exit(1);
		char in[16] = "";
		write(s, "from a copy", 11);
		read(s, in, sizeof in - 1);
		_exit(strcmp(in, "to a copy") ? 2 : 0);
	}
	served = accept(listener, NULL, NULL);
	memset(buf, 0, sizeof buf);
	long got = read(served, buf, sizeof buf - 1);
	write(served, "to a copy", 9);
	int status;
	waitpid(child, &status, 0);
	printf("a copy of the process connects and writes: read %ld \"%s\"; it ends with %d having read the answer\n", got, buf, WEXITSTATUS(status));
	close(served);

	close(listener);
	other = socket(AF_INET, SOCK_STREAM, 0);
	b = here(port);
	printf("connected to the port once the listener is closed: %s", said(connect(other, (struct sockaddr *)&b, sizeof b)));
	printf("; written to, connected to nobody: %s", said(send(other, "x", 1, MSG_NOSIGNAL)));
	close(other);
	other = socket(AF_INET, SOCK_STREAM, 0);
	printf("; one that listens with no name of its own: %s, with a port %d\n", said(listen(other, 1)), port_of(other) != 0);
	close(other);
	more();
	further();
	third();
	return 0;
}
