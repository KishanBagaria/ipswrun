// TCP between sockets of the machine itself by the newer Internet domain (::1): what the ends
// are named, a socket at every address (::) taking those who come by the older domain too
// unless told to have nothing to do with it (IPV6_V6ONLY), an address of the older domain said
// in the newer (::ffff:127.0.0.1), which sockets of the two domains may have one port, and
// what the calls answer of addresses that are not right. It never says a port's number. It
// prints the same natively on a Mac as under ipswrun.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int port; // the port spoken of, which a name is said to have or not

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

static struct sockaddr_in6 newer(const char *address, int at) {
	struct sockaddr_in6 a = {.sin6_len = sizeof a, .sin6_family = AF_INET6, .sin6_port = htons(at)};
	inet_pton(AF_INET6, address, &a.sin6_addr);
	return a;
}

static struct sockaddr_in older(const char *address, int at) {
	struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_port = htons(at)};
	inet_pton(AF_INET, address, &a.sin_addr);
	return a;
}

// named says a socket's own name, or that of the one it is connected to.
static const char *named(int s, int other) {
	static char text[6][96];
	static int next;
	char *t = text[next++ % 6], address[64] = "?";
	unsigned char b[64];
	socklen_t len = sizeof b;
	memset(b, 0x55, sizeof b);
	if (other ? getpeername(s, (struct sockaddr *)b, &len) : getsockname(s, (struct sockaddr *)b, &len)) {
		snprintf(t, 96, "%s", strerror(errno));
		return t;
	}
	int at = b[2] << 8 | b[3];
	inet_ntop(b[1], b + (b[1] == AF_INET ? 4 : 8), address, sizeof address);
	snprintf(t, 96, "%s at %s port, in %u bytes of family %d", address, at == port ? "the" : at ? "another" : "no", len, b[1]);
	return t;
}

static int six(void) { return socket(AF_INET6, SOCK_STREAM, 0); }
static int four(void) { return socket(AF_INET, SOCK_STREAM, 0); }

static const char *bound6(int s, const char *address, int at) {
	struct sockaddr_in6 a = newer(address, at);
	return said(bind(s, (struct sockaddr *)&a, sizeof a));
}

static const char *bound4(int s, const char *address, int at) {
	struct sockaddr_in a = older(address, at);
	return said(bind(s, (struct sockaddr *)&a, sizeof a));
}

static const char *joined6(int s, const char *address, int at) {
	struct sockaddr_in6 a = newer(address, at);
	return said(connect(s, (struct sockaddr *)&a, sizeof a));
}

static const char *joined4(int s, const char *address, int at) {
	struct sockaddr_in a = older(address, at);
	return said(connect(s, (struct sockaddr *)&a, sizeof a));
}

static int port_of(int s) {
	unsigned char b[64];
	socklen_t len = sizeof b;
	getsockname(s, (struct sockaddr *)b, &len);
	return b[2] << 8 | b[3];
}

static int option(int s, int level, int which) {
	int v = -1;
	socklen_t len = sizeof v;
	if (getsockopt(s, level, which, &v, &len))
		return -errno;
	return v;
}

static const char *set(int s, int level, int which, int value) {
	return said(setsockopt(s, level, which, &value, sizeof value));
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	signal(SIGPIPE, SIG_IGN);
	char buf[64];
	struct stat st;

	int lis = six();
	printf("a socket of the newer domain: %s; its name at first: %s; whom it is connected to: %s; it has only to do with its own domain: %d\n", lis < 0 ? strerror(errno) : "made", named(lis, 0), named(lis, 1), option(lis, IPPROTO_IPV6, IPV6_V6ONLY));
	printf("bound to ::1 at a port of the kernel's choosing: %s", bound6(lis, "::1", 0));
	port = port_of(lis);
	printf("; its name: %s; bound again: %s; it listens: %s\n", named(lis, 0), bound6(lis, "::1", 0), said(listen(lis, 4)));
	int in = six();
	printf("another connects: %s; its name: %s; whom it is connected to: %s; again: %s\n", joined6(in, "::1", port), named(in, 0), named(in, 1), joined6(in, "::1", port));
	unsigned char from[64];
	socklen_t len = sizeof from;
	memset(from, 0x55, sizeof from);
	int got = accept(lis, (struct sockaddr *)from, &len);
	printf("it is accepted, from an address of %u bytes of family %d; the accepted end: %s, connected to %s; a write: %s", len, from[1], named(got, 0), named(got, 1), said(write(in, "hello", 5)));
	printf(", read as: %s\n", said(read(got, buf, sizeof buf)));
	fstat(in, &st);
	int fresh = six();
	printf("a connected one is: mode %o, with blocks of %d, holding %d to send and %d to receive, a segment of %d; one that listens holds %d; a fresh one's segment: %d\n", st.st_mode, (int)st.st_blksize, option(in, SOL_SOCKET, SO_SNDBUF), option(in, SOL_SOCKET, SO_RCVBUF), option(in, IPPROTO_TCP, TCP_MAXSEG), option(lis, SOL_SOCKET, SO_SNDBUF), option(fresh, IPPROTO_TCP, TCP_MAXSEG));
	close(in), close(got), close(lis), close(fresh);

	// At every address, with and without the older domain.
	for (int only = 0; only < 2; only++) {
		lis = six();
		if (only)
			printf("told to have only to do with its own domain: %s, then %d; ", set(lis, IPPROTO_IPV6, IPV6_V6ONLY, 1), option(lis, IPPROTO_IPV6, IPV6_V6ONLY));
		printf("one bound to every address: %s", bound6(lis, "::", 0));
		port = port_of(lis);
		printf("; its name: %s; it listens: %s", named(lis, 0), said(listen(lis, 4)));
		in = six();
		printf("; one connects to ::1: %s", joined6(in, "::1", port));
		got = accept(lis, NULL, NULL);
		printf("; the accepted end: %s, connected to %s", named(got, 0), named(got, 1));
		close(in), close(got);
		in = four();
		printf("; one of the older domain connects to 127.0.0.1: %s; its name: %s; whom it is connected to: %s", joined4(in, "127.0.0.1", port), named(in, 0), named(in, 1));
		struct pollfd waits = {lis, POLLIN, 0};
		if (poll(&waits, 1, only ? 0 : 5000) == 1) {
			got = accept(lis, NULL, NULL);
			printf("; the accepted end: %s, connected to %s, with only its own domain: %d; a write: %s", named(got, 0), named(got, 1), option(got, IPPROTO_IPV6, IPV6_V6ONLY), said(write(in, "hi", 2)));
			printf(", read as: %s", said(read(got, buf, sizeof buf)));
			close(got);
		} else
			printf("; nobody waits to be accepted");
		close(in);
		in = six();
		printf("; one connects to no address: %s, and is connected to %s\n", joined6(in, "::", port), named(in, 1));
		close(accept(lis, NULL, NULL));
		close(in), close(lis);
	}

	// An address of the older domain said in the newer.
	lis = four();
	bound4(lis, "127.0.0.1", 0);
	port = port_of(lis);
	listen(lis, 4);
	in = six();
	printf("to one of the older domain that listens, one of the newer connects at ::ffff:127.0.0.1: %s; its name: %s; whom it is connected to: %s", joined6(in, "::ffff:127.0.0.1", port), named(in, 0), named(in, 1));
	got = accept(lis, NULL, NULL);
	printf("; the accepted end: %s, connected to %s; it holds %d to send, a segment of %d", named(got, 0), named(got, 1), option(in, SOL_SOCKET, SO_SNDBUF), option(in, IPPROTO_TCP, TCP_MAXSEG));
	close(in), close(got);
	in = six();
	set(in, IPPROTO_IPV6, IPV6_V6ONLY, 1);
	printf("; one with only its own domain: %s", joined6(in, "::ffff:127.0.0.1", port));
	close(in), in = six();
	printf("; at ::1, where only the older listens: %s", joined6(in, "::1", port));
	close(in), in = six();
	printf("; one bound to ::ffff:127.0.0.1: %s, named %s", bound6(in, "::ffff:127.0.0.1", 0), named(in, 0));
	close(in), in = six();
	set(in, IPPROTO_IPV6, IPV6_V6ONLY, 1);
	printf("; with only its own domain: %s\n", bound6(in, "::ffff:127.0.0.1", 0));
	close(in), close(lis);

	// A port one socket has, bound to by another, each at every address or at this machine's.
	static const char *fours[] = {"0.0.0.0", "127.0.0.1"}, *sixes[] = {"::", "::1"};
	printf("a port a socket of the older domain has, bound to by one of the newer:");
	for (int only = 0; only < 2; only++)
		for (int i = 0; i < 2; i++)
			for (int j = 0; j < 2; j++) {
				int x = four(), y = six();
				if (only)
					set(y, IPPROTO_IPV6, IPV6_V6ONLY, 1);
				bound4(x, fours[i], 0);
				printf(" %s then %s%s %s;", fours[i], sixes[j], only ? " alone" : "", strcmp(bound6(y, sixes[j], port_of(x)), "0") ? "no" : "yes");
				close(x), close(y);
			}
	printf("\none of the newer has, bound to by one of the older:");
	for (int only = 0; only < 2; only++)
		for (int i = 0; i < 2; i++)
			for (int j = 0; j < 2; j++) {
				int x = six(), y = four();
				if (only)
					set(x, IPPROTO_IPV6, IPV6_V6ONLY, 1);
				bound6(x, sixes[i], 0);
				printf(" %s%s then %s %s;", sixes[i], only ? " alone" : "", fours[j], strcmp(bound4(y, fours[j], port_of(x)), "0") ? "no" : "yes");
				close(x), close(y);
			}
	printf("\none of the newer has, bound to by another of the newer:");
	for (int i = 0; i < 2; i++)
		for (int j = 0; j < 2; j++) {
			int x = six(), y = six();
			bound6(x, sixes[i], 0);
			printf(" %s then %s %s;", sixes[i], sixes[j], strcmp(bound6(y, sixes[j], port_of(x)), "0") ? "no" : "yes");
			close(x), close(y);
		}
	printf("\n");

	// Addresses that are not right, and connections refused.
	int gone = six();
	bound6(gone, "::1", 0);
	int nowhere = port_of(gone);
	close(gone);
	in = six();
	port = nowhere;
	printf("connected where nothing listens: %s; its name then: %s; whom it is connected to: %s; again: %s", joined6(in, "::1", nowhere), named(in, 0), named(in, 1), joined6(in, "::1", nowhere));
	close(in);
	lis = six();
	bound6(lis, "::1", 0);
	port = port_of(lis);
	listen(lis, 8);
	in = six();
	struct sockaddr_in6 a = newer("::1", port);
	struct sockaddr_in b = older("127.0.0.1", port);
	printf("; to the port 0: %s; with an address of 16 bytes: %s; of 27: %s; of 32: %s", joined6(in, "::1", 0), said(connect(in, (struct sockaddr *)&a, 16)), said(connect(in, (struct sockaddr *)&a, 27)), said(connect(in, (struct sockaddr *)&a, 32)));
	a.sin6_family = AF_INET;
	printf("; that says it is of the older domain: %s", said(connect(in, (struct sockaddr *)&a, sizeof a)));
	a.sin6_family = 0;
	printf("; of no family: %s; with one of the older domain's: %s", said(connect(in, (struct sockaddr *)&a, sizeof a)), said(connect(in, (struct sockaddr *)&b, sizeof b)));
	a = newer("::1", port);
	int old = four();
	printf("; a socket of the older domain connected with one of the newer's: %s, bound to one: %s", said(connect(old, (struct sockaddr *)&a, sizeof a)), said(bind(old, (struct sockaddr *)&a, sizeof a)));
	printf("; bound to ::2: %s; with an address of 16 bytes: %s; with one of the older domain's: %s", bound6(in, "::2", 0), said(bind(in, (struct sockaddr *)&a, 16)), said(bind(in, (struct sockaddr *)&b, sizeof b)));
	a.sin6_scope_id = 1;
	printf("; connected with the loopback's scope: %s", said(connect(in, (struct sockaddr *)&a, sizeof a)));
	close(accept(lis, NULL, NULL));
	close(in), in = six();
	a.sin6_scope_id = 0, a.sin6_flowinfo = htonl(0x12345);
	printf("; with a flow: %s, connected to %s", said(connect(in, (struct sockaddr *)&a, sizeof a)), named(in, 1));
	close(accept(lis, NULL, NULL));
	close(in), in = six();
	fcntl(in, F_SETFL, O_NONBLOCK);
	printf("; not waiting: %s", joined6(in, "::1", port));
	close(accept(lis, NULL, NULL));
	close(in), close(lis), close(old);
	lis = six();
	listen(lis, 2);
	port = port_of(lis);
	printf("; one that listens with no name of its own: %s\n", named(lis, 0));
	close(lis);

	// The options of the domain.
	in = six(), old = four();
	printf("only its own domain, told 5: %s, then %d; told 0: %s, then %d", set(in, IPPROTO_IPV6, IPV6_V6ONLY, 5), option(in, IPPROTO_IPV6, IPV6_V6ONLY), set(in, IPPROTO_IPV6, IPV6_V6ONLY, 0), option(in, IPPROTO_IPV6, IPV6_V6ONLY));
	printf("; how far a packet goes: %d; its class: %d; the older domain's kind of service: %s, set: %s; kept alive: %d", option(in, IPPROTO_IPV6, IPV6_UNICAST_HOPS), option(in, IPPROTO_IPV6, IPV6_TCLASS), option(in, IPPROTO_IP, IP_TOS) < 0 ? "not said" : "said", set(in, IPPROTO_IP, IP_TOS, 16), option(in, SOL_SOCKET, SO_KEEPALIVE));
	bound6(in, "::1", 0);
	printf("; told once it has a name: %s; of a socket of the older domain: %s, told: %s", set(in, IPPROTO_IPV6, IPV6_V6ONLY, 1), option(old, IPPROTO_IPV6, IPV6_V6ONLY) < 0 ? "not said" : "said", set(old, IPPROTO_IPV6, IPV6_V6ONLY, 1));
	printf("; a stream of the newer domain of the protocol 6: %s, of 17: %s, of 58: %s\n", six() < 0 ? strerror(errno) : "made", said(socket(AF_INET6, SOCK_STREAM, 17)), said(socket(AF_INET6, SOCK_STREAM, 58)));
	return 0;
}
