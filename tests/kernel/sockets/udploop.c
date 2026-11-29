// Datagrams between sockets of the machine itself (UDP over 127.0.0.1 and ::1): names, a port
// of the kernel's choosing, whom a datagram is from, where one ends and the next begins, one cut
// short, a socket connected and what it is told when nobody has the port, which sockets may
// have one port, the sizes, and the two domains with each other. It waits for each datagram
// with poll, since a Mac's comes a moment after it was sent, and never says a port's number.
// It prints the same natively on a Mac as under ipswrun.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

static int port[4]; // the ports spoken of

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

static const char *which(int at) {
	for (int i = 0; i < 4; i++)
		if (at && at == port[i])
			return (const char *[]){"the first", "the second", "the third", "the fourth"}[i];
	return at ? "another" : "no";
}

static const char *shown(const unsigned char *b, socklen_t len) {
	static char text[6][112];
	static int next;
	char *t = text[next++ % 6], address[64] = "?";
	inet_ntop(b[1], b + (b[1] == AF_INET ? 4 : 8), address, sizeof address);
	snprintf(t, 112, "%s at %s port, in %u bytes", address, which(b[2] << 8 | b[3]), len);
	return t;
}

static const char *named(int s, int other) {
	unsigned char b[64];
	socklen_t len = sizeof b;
	memset(b, 0x55, sizeof b);
	if (other ? getpeername(s, (struct sockaddr *)b, &len) : getsockname(s, (struct sockaddr *)b, &len))
		return strerror(errno);
	return shown(b, len);
}

static int four(void) { return socket(AF_INET, SOCK_DGRAM, 0); }
static int six(void) { return socket(AF_INET6, SOCK_DGRAM, 0); }

static struct sockaddr_storage at(const char *address, int p, socklen_t *len) {
	struct sockaddr_storage s;
	memset(&s, 0, sizeof s);
	if (strchr(address, ':')) {
		struct sockaddr_in6 *a = (void *)&s;
		a->sin6_len = *len = sizeof *a, a->sin6_family = AF_INET6, a->sin6_port = htons(p);
		inet_pton(AF_INET6, address, &a->sin6_addr);
	} else {
		struct sockaddr_in *a = (void *)&s;
		a->sin_len = *len = sizeof *a, a->sin_family = AF_INET, a->sin_port = htons(p);
		inet_pton(AF_INET, address, &a->sin_addr);
	}
	return s;
}

static const char *bound(int s, const char *address, int p) {
	socklen_t len;
	struct sockaddr_storage a = at(address, p, &len);
	return said(bind(s, (struct sockaddr *)&a, len));
}

static const char *joined(int s, const char *address, int p) {
	socklen_t len;
	struct sockaddr_storage a = at(address, p, &len);
	return said(connect(s, (struct sockaddr *)&a, len));
}

static const char *sent(int s, int n, const char *address, int p) {
	static char data[70000];
	socklen_t len;
	struct sockaddr_storage a = at(address, p, &len);
	return said(sendto(s, data, n, 0, (struct sockaddr *)&a, len));
}

static int port_of(int s) {
	unsigned char b[64];
	socklen_t len = sizeof b;
	getsockname(s, (struct sockaddr *)b, &len);
	return b[2] << 8 | b[3];
}

// comes waits until something can be received, for no longer than five seconds.
static int comes(int s) {
	struct pollfd p = {s, POLLIN, 0};
	return poll(&p, 1, 5000) == 1;
}

// got receives a datagram that is waited for, and says how long it was and whom it was from.
static const char *got(int s, int room) {
	static char text[4][160], data[70000];
	static int next;
	char *t = text[next++ % 4];
	unsigned char from[64];
	socklen_t len = sizeof from;
	if (!comes(s))
		return "nothing comes";
	long r = recvfrom(s, data, room, 0, (struct sockaddr *)from, &len);
	if (r < 0)
		return strerror(errno);
	snprintf(t, 160, "%ld from %s", r, shown(from, len));
	return t;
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
	char data[256];

	int a = four(), b = four();
	printf("a datagram socket's name at first: %s; bound to 127.0.0.1 at a port of the kernel's choosing: %s", named(a, 0), bound(a, "127.0.0.1", 0));
	port[0] = port_of(a);
	printf("; its name: %s; bound again: %s; whom it is connected to: %s\n", named(a, 0), bound(a, "127.0.0.1", 0), named(a, 1));
	printf("another sends it 5 bytes: %s; the sender's name then: %s; it comes as %s", sent(b, 5, "127.0.0.1", port[0]), named(b, 0), got(a, 100));
	port[1] = port_of(b);
	printf("; an answer to where it came from: %s, which comes as %s\n", sent(a, 6, "127.0.0.1", port[1]), got(b, 100));
	printf("three of 5, 0 and 9 bytes: %s, %s, %s", sent(b, 5, "127.0.0.1", port[0]), sent(b, 0, "127.0.0.1", port[0]), sent(b, 9, "127.0.0.1", port[0]));
	comes(a);
	printf("; the first is said to be of %d; with room for 3: %s; then %s; then %s", option(a, SOL_SOCKET, SO_NREAD), got(a, 3), got(a, 100), got(a, 100));
	fcntl(a, F_SETFL, O_NONBLOCK | O_RDWR);
	printf("; then, not waiting: %s\n", said(recv(a, data, sizeof data, 0)));
	fcntl(a, F_SETFL, O_RDWR);
	sent(b, 10, "127.0.0.1", port[0]);
	comes(a);
	struct iovec part = {data, 4};
	struct msghdr m = {.msg_iov = &part, .msg_iovlen = 1};
	printf("one of 10 looked at: %s; received as a message with room for 4: %s", said(recv(a, data, sizeof data, MSG_PEEK)), said(recvmsg(a, &m, 0)));
	printf(", marked %x\n", m.msg_flags);

	// Connected.
	printf("the second connected to the first: %s; its name: %s; whom it is connected to: %s; a write of 7: %s", joined(b, "127.0.0.1", port[0]), named(b, 0), named(b, 1), said(write(b, data, 7)));
	printf(", which comes as %s; a send to an address all the same: %s", got(a, 100), sent(b, 5, "127.0.0.1", port[0]));
	int c = four();
	printf("; a third sends to the second, which is not connected to it: %s", sent(c, 5, "127.0.0.1", port[1]));
	printf("; the first sends to it: %s, and it has %s", sent(a, 8, "127.0.0.1", port[1]), got(b, 100));
	fcntl(b, F_SETFL, O_NONBLOCK | O_RDWR);
	printf(", and nothing more: %s\n", said(recv(b, data, sizeof data, 0)));
	fcntl(b, F_SETFL, O_RDWR);
	struct sockaddr none = {.sa_len = sizeof none, .sa_family = AF_UNSPEC};
	printf("connected to no family: %s; whom it is connected to then: %s; its name: %s; a write: %s", said(connect(b, &none, sizeof none)), named(b, 1), named(b, 0), said(write(b, data, 1)));
	printf("; connected to the port 0: %s; to no address at the first's port: %s, and then to %s\n", joined(b, "127.0.0.1", 0), joined(b, "0.0.0.0", port[0]), named(b, 1));

	// Nobody has the port.
	int gone = four();
	bound(gone, "127.0.0.1", 0);
	port[2] = port_of(gone);
	close(gone);
	printf("a datagram to a port nobody has, from one that is not connected: %s, and its error then: %d", sent(c, 5, "127.0.0.1", port[2]), option(c, SOL_SOCKET, SO_ERROR));
	int d = four();
	printf("; one connected there: %s, to %s; a write: %s", joined(d, "127.0.0.1", port[2]), named(d, 1), said(write(d, data, 5)));
	printf("; then it %s to be read; its error: %s, and again: %d", comes(d) ? "has something" : "has nothing", strerror(option(d, SOL_SOCKET, SO_ERROR)), option(d, SOL_SOCKET, SO_ERROR));
	printf("\n"); // what a second and a third are told is by how often a Mac says that nobody was there
	close(d), close(c);

	// How long one may be.
	printf("it sends at most %d at once and holds %d; one of 9216: %s", option(b, SOL_SOCKET, SO_SNDBUF), option(a, SOL_SOCKET, SO_RCVBUF), sent(c = four(), 9216, "127.0.0.1", port[0]));
	printf(", which comes as %s; of 9217: %s; told to send 65535 at once: %s; of 9217 then: %s", got(a, 70000), sent(c, 9217, "127.0.0.1", port[0]), set(c, SOL_SOCKET, SO_SNDBUF, 65535), sent(c, 9217, "127.0.0.1", port[0]));
	printf(", which comes as %s; of 65507: %s", got(a, 70000), sent(c, 65507, "127.0.0.1", port[0]));
	printf(", which comes as %s; of 65508: %s; told to hold nothing: %s\n", got(a, 70000), sent(c, 65508, "127.0.0.1", port[0]), set(c, SOL_SOCKET, SO_RCVBUF, 0));
	close(c);

	// One port, more than one socket.
	static const char *fours[] = {"127.0.0.1", "0.0.0.0"};
	printf("a port one has, bound to by another:");
	for (int i = 0; i < 2; i++)
		for (int j = 0; j < 2; j++) {
			int x = four(), y = four();
			bound(x, fours[i], 0);
			printf(" %s then %s %s;", fours[i], fours[j], strcmp(bound(y, fours[j], port_of(x)), "0") ? "no" : "yes");
			close(x), close(y);
		}
	int x = four(), y = four(), z = socket(AF_INET, SOCK_STREAM, 0);
	set(x, SOL_SOCKET, SO_REUSEPORT, 1), set(y, SOL_SOCKET, SO_REUSEPORT, 1);
	bound(x, "127.0.0.1", 0);
	printf(" both told the port may be used again: %s; a TCP socket at the same port: %s", bound(y, "127.0.0.1", port_of(x)), bound(z, "127.0.0.1", port_of(x)));
	close(x), close(y), close(z);
	x = four(), y = four(), z = four();
	set(y, SOL_SOCKET, SO_REUSEADDR, 1), set(z, SOL_SOCKET, SO_REUSEADDR, 1);
	bound(x, "0.0.0.0", 0);
	printf("; one told the address may be, at 127.0.0.1 where the other has every address: %s, and where the other has 127.0.0.1 too: %s\n", bound(y, "127.0.0.1", port_of(x)), bound(z, "127.0.0.1", port_of(x)));
	close(x), close(y), close(z), close(a), close(b);

	// The newer domain, and the two with each other.
	a = six(), b = six();
	printf("of the newer domain, its name at first: %s; bound to ::1: %s", named(a, 0), bound(a, "::1", 0));
	port[0] = port_of(a), port[1] = port[2] = 0;
	printf("; its name: %s; one sends it 5: %s, named %s then, and it comes as %s", named(a, 0), sent(b, 5, "::1", port[0]), named(b, 0), got(a, 100));
	printf("; connected: %s, named %s, to %s; to the port 0: %s\n", joined(b, "::1", port[0]), named(b, 0), named(b, 1), sent(a, 1, "::1", 0));
	close(a), close(b);
	a = six(), b = four(), c = six();
	bound(a, "::", 0);
	port[0] = port_of(a);
	printf("one at every address: %s; one of the older domain sends to 127.0.0.1: %s", named(a, 0), sent(b, 5, "127.0.0.1", port[0]));
	printf(", which comes as %s; one of the newer to ::ffff:127.0.0.1: %s, named %s then", got(a, 100), sent(c, 7, "::ffff:127.0.0.1", port[0]), named(c, 0));
	printf(", which comes as %s; connected there: %s, named %s, to %s", got(a, 100), joined(c, "::ffff:127.0.0.1", port[0]), named(c, 0), named(c, 1));
	x = four(), y = six();
	printf("; its port bound to by one of the older domain: %s; by one of the newer at ::1: %s\n", bound(x, "127.0.0.1", port[0]), bound(y, "::1", port[0]));
	close(a), close(b), close(c), close(x), close(y);
	a = six(), b = four(), c = four();
	printf("one told to have only to do with its own domain: %s, at every address: %s", set(a, IPPROTO_IPV6, IPV6_V6ONLY, 1), bound(a, "::", 0));
	port[0] = port_of(a);
	printf("; one of the older domain bound to its port: %s", bound(b, "127.0.0.1", port[0]));
	printf(", to which what is sent to 127.0.0.1 comes: %s, as %s; told otherwise once it has a name: %s\n", sent(c, 5, "127.0.0.1", port[0]), got(b, 100), set(a, IPPROTO_IPV6, IPV6_V6ONLY, 0));
	close(a), close(b), close(c);
	a = four(), b = six(), c = six(), d = six();
	bound(a, "127.0.0.1", 0);
	port[0] = port_of(a);
	printf("to one of the older domain, one of the newer bound to ::ffff:127.0.0.1: %s, named %s, sends at ::ffff:127.0.0.1: %s", bound(b, "::ffff:127.0.0.1", 0), named(b, 0), sent(b, 5, "::ffff:127.0.0.1", port[0]));
	printf(", which comes as %s; and to ::1: %s; one bound to ::1 sends at ::ffff:127.0.0.1: %s%s", got(a, 100), sent(b, 5, "::1", port[0]), bound(c, "::1", 0) + 1, sent(c, 5, "::ffff:127.0.0.1", port[0]));
	printf("; one of the newer sent to an address of the older's: %s; one of the older connected to one of the newer's: %s; bound to ::2: %s\n", sent(d, 5, "127.0.0.1", port[0]), joined(a, "::1", port[0]), bound(d, "::2", 0));

	// The options that are kept.
	printf("told and said back: that the address may be used again %s, %d; the port %s, %d; to all %s, %d; the kind of service %s, %d; how far %d, then %s, %d; of the newer domain how far %s, %d, its class %s, %d, and the older's kind of service: %s\n",
		set(a, SOL_SOCKET, SO_REUSEADDR, 1), option(a, SOL_SOCKET, SO_REUSEADDR), set(a, SOL_SOCKET, SO_REUSEPORT, 1), option(a, SOL_SOCKET, SO_REUSEPORT), set(a, SOL_SOCKET, SO_BROADCAST, 1), option(a, SOL_SOCKET, SO_BROADCAST),
		set(a, IPPROTO_IP, IP_TOS, 16), option(a, IPPROTO_IP, IP_TOS), option(a, IPPROTO_IP, IP_TTL), set(a, IPPROTO_IP, IP_TTL, 5), option(a, IPPROTO_IP, IP_TTL),
		set(d, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 5), option(d, IPPROTO_IPV6, IPV6_UNICAST_HOPS), set(d, IPPROTO_IPV6, IPV6_TCLASS, 5), option(d, IPPROTO_IPV6, IPV6_TCLASS), set(d, IPPROTO_IP, IP_TOS, 5));
	return 0;
}
