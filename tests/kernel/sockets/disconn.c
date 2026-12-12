// disconnectx on local-only sockets. Record endpoints and queued bytes,
// omitting the kernel's choice of ephemeral ports.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int result(int n) { return n < 0 ? -errno : n; }

static int drop(int fd, unsigned aid, unsigned cid) {
	return result(disconnectx(fd, aid, cid));
}

static int peer(int s) {
	struct sockaddr_storage a;
	socklen_t n = sizeof a;
	return result(getpeername(s, (void *)&a, &n));
}

static void udp(int mapped, int bound) {
	int family = mapped ? AF_INET : AF_INET6;
	int s = socket(AF_INET6, SOCK_DGRAM, 0), t = socket(family, SOCK_DGRAM, 0);
	struct sockaddr_in6 dest = {.sin6_len = sizeof dest, .sin6_family = AF_INET6};
	inet_pton(AF_INET6, mapped ? "::ffff:127.0.0.1" : "::1", &dest.sin6_addr);
	struct sockaddr_in v4 = {.sin_len = sizeof v4, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	struct sockaddr *to = mapped ? (void *)&v4 : (void *)&dest;
	socklen_t n = to->sa_len;
	if (bound && bind(s, (void *)&dest, sizeof dest)) { perror("bind sender"); return; }
	if (bind(t, to, n) || getsockname(t, to, &n)) { perror("bind peer"); return; }
	if (mapped) dest.sin6_port = v4.sin_port;
	printf("udp mapped %d bound %d invalid %d fresh %d", mapped, bound, drop(s, 7, 4), drop(s, 0, 0));
	printf(" connect %d", result(connect(s, (void *)&dest, sizeof dest)));
	printf(" invalid %d peer %d\n", drop(s, 1, 0), peer(s));
	struct sockaddr_in6 before, after;
	n = sizeof before;
	getsockname(s, (void *)&before, &n);
	char b = 0;
	struct sockaddr_storage from;
	n = sizeof from;
	if (send(s, "a", 1, 0) != 1 || recvfrom(t, &b, 1, 0, (void *)&from, &n) != 1 ||
	    sendto(t, "b", 1, 0, (void *)&from, n) != 1 || recv(s, &b, 1, MSG_PEEK) != 1) { perror("datagram"); return; }
	printf("drop %d", drop(s, ~0u, 42));
	n = sizeof after;
	int name = result(getsockname(s, (void *)&after, &n));
	printf(" name %d family %d same port %d any %d peer %d", name, after.sin6_family,
	       after.sin6_port == before.sin6_port, IN6_IS_ADDR_UNSPECIFIED(&after.sin6_addr), peer(s));
	printf(" queued %d", result(recv(s, &b, 1, MSG_DONTWAIT)));
	printf(" send %d repeat %d", result(send(s, "c", 1, 0)), drop(s, 0, ~0u));
	struct sockaddr_in6 other = dest;
	inet_pton(AF_INET6, mapped ? "::1" : "::ffff:127.0.0.1", &other.sin6_addr);
	printf(" switch %d", result(connect(s, (void *)&other, sizeof other)));
	printf(" reconnect %d", result(connect(s, (void *)&dest, sizeof dest)));
	printf(" send %d", result(send(s, "d", 1, 0)));
	printf(" drop %d", drop(s, 0, 1));
	if (connect(s, (void *)&dest, sizeof dest)) { perror("reconnect"); return; }
	struct sockaddr_in6 none = {0};
	printf(" unspec %d", result(connect(s, (void *)&none, sizeof none)));
	none.sin6_port = dest.sin6_port;
	printf(" unspec port %d", result(connect(s, (void *)&none, sizeof none)));
	printf(" peer %d\n", peer(s));
	close(s); close(t);
}

static void tcp(int kind) {
	int s = socket(AF_INET, SOCK_STREAM, 0), t = -1, listener = -1, one = 1;
	struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t len = sizeof a;
	setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
	if (kind >= 1) {
		listener = kind == 1 ? s : socket(AF_INET, SOCK_STREAM, 0);
		if (bind(listener, (void *)&a, len) || getsockname(listener, (void *)&a, &len) || listen(listener, 1)) { perror("listen"); return; }
	}
	char b;
	if (kind >= 2) {
		if (connect(s, (void *)&a, len) || (t = accept(listener, NULL, NULL)) < 0) { perror("connect"); return; }
		if (kind == 3) {
			send(t, "x", 1, 0);
			recv(s, &b, 1, MSG_PEEK);
		}
	}
	printf("tcp %d invalid %d", kind, drop(s, 3, 4));
	printf(" drop %d", drop(s, 0, 4));
	if (t >= 0) printf(" other %d", result(recv(t, &b, 1, 0)));
	struct pollfd f = {s, POLLIN|POLLOUT, 0};
	poll(&f, 1, 0);
	printf(" poll %d peer %d", f.revents, peer(s));
	printf(" recv %d", result(recv(s, &b, 1, MSG_DONTWAIT)));
	printf(" send %d", result(send(s, "x", 1, 0)));
	printf(" again %d", drop(s, ~0u, ~0u));
	printf(" shutdown %d", result(shutdown(s, SHUT_RDWR)));
	// A gracefully disconnected connection can listen again once the
	// peer has acknowledged its FIN. Omit that timing-dependent result.
	if (kind != 2) printf(" listen %d", result(listen(s, 1)));
	puts("");
	close(s);
	if (t >= 0) { close(t); close(listener); }
}

// A disconnected listener stops taking new connections, but accept can
// still retrieve an already completed one.
static void pending(void) {
	int listener = socket(AF_INET6, SOCK_STREAM, 0), s = socket(AF_INET6, SOCK_STREAM, 0);
	struct sockaddr_in6 a = {.sin6_len = sizeof a, .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
	socklen_t n = sizeof a;
	if (bind(listener, (void *)&a, n) || getsockname(listener, (void *)&a, &n) ||
	    listen(listener, 1) || connect(s, (void *)&a, n)) { perror("pending"); return; }
	struct pollfd ready = {listener, POLLIN|POLLOUT, 0};
	poll(&ready, 1, 1000);
	printf("pending drop %d", drop(listener, 0, 0));
	poll(&ready, 1, 0);
	printf(" poll %d", ready.revents);
	fcntl(listener, F_SETFL, O_NONBLOCK);
	int t = accept(listener, NULL, NULL);
	printf(" accepted %d", t >= 0);
	printf(" empty %d", result(accept(listener, NULL, NULL)));
	printf(" client drop %d\n", drop(s, ~0u, 5));
	close(t); close(s); close(listener);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	for (int mapped = 0; mapped <= 1; mapped++)
		for (int bound = 0; bound <= 1; bound++) udp(mapped, bound);
	for (int i = 0; i < 4; i++) tcp(i);
	pending();
	int types[][3] = {{AF_LOCAL, SOCK_DGRAM, 0}, {AF_LOCAL, SOCK_STREAM, 0}, {PF_SYSTEM, SOCK_DGRAM, 2},
	                  {PF_SYSTEM, SOCK_RAW, 1}, {PF_ROUTE, SOCK_RAW, 0}, {AF_INET, SOCK_DGRAM, IPPROTO_ICMP},
	                  {AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6}};
	for (unsigned i = 0; i < sizeof types / sizeof *types; i++) {
		int fd = socket(types[i][0], types[i][1], types[i][2]);
		printf("other %u any %d invalid %d\n", i, drop(fd, 0, 0), drop(fd, 1, 0));
		close(fd);
	}
	return 0;
}
