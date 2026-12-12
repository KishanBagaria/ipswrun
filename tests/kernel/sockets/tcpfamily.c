// Local address family after bind or an unsuccessful connect. Both
// destination ports are dedicated listeners on the loopback interface.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

static int result(int r) { return r < 0 ? -errno : r; }

static int listener(int six, uint16_t *port) {
	int l = socket(six ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in6 v6 = {.sin6_len=sizeof v6, .sin6_family=AF_INET6, .sin6_addr=in6addr_loopback};
	struct sockaddr_in v4 = {.sin_len=sizeof v4, .sin_family=AF_INET, .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
	struct sockaddr *a = six ? (void *)&v6 : (void *)&v4;
	socklen_t n = a->sa_len;
	if (bind(l, a, n) || getsockname(l, a, &n) || listen(l, 4)) exit(1);
	*port = six ? v6.sin6_port : v4.sin_port;
	return l;
}

enum { loop, mapped, any, mapped_any, plain, linklo };
static struct sockaddr_in6 addr(int kind, uint16_t port, uint32_t scope) {
	static const char *ips[] = {"::1", "::ffff:127.0.0.1", "::", "::ffff:0.0.0.0", "::1", "fe80::1"};
	struct sockaddr_in6 a = {.sin6_len=sizeof a, .sin6_family=kind == plain ? 0 : AF_INET6,
		.sin6_port=port, .sin6_scope_id=scope};
	if (inet_pton(AF_INET6, ips[kind], &a.sin6_addr) != 1) exit(2);
	return a;
}

static int setup(int s, int kind, int fail, uint32_t scope) {
	struct sockaddr_in6 a = addr(kind, 0, scope);
	return result(fail ? connect(s, (void *)&a, sizeof a) : bind(s, (void *)&a, sizeof a));
}

static uint16_t name(int s, int peer) {
	struct sockaddr_in6 a;
	socklen_t n = sizeof a;
	if (peer ? getpeername(s, (void *)&a, &n) : getsockname(s, (void *)&a, &n)) exit(3);
	printf(" %c/%u", IN6_IS_ADDR_LOOPBACK(&a.sin6_addr) ? '6' : IN6_IS_ADDR_UNSPECIFIED(&a.sin6_addr) ? '*' :
		IN6_IS_ADDR_V4MAPPED(&a.sin6_addr) ? '4' : IN6_IS_ADDR_LINKLOCAL(&a.sin6_addr) ? 'L' : '?', a.sin6_scope_id);
	return a.sin6_port;
}

static void sharing(int kind, int share) {
	int s = socket(AF_INET6, SOCK_STREAM, 0), yes = 1;
	if (share && setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &yes, sizeof yes)) exit(5);
	if (setup(s, kind, 1, 0) >= 0) exit(6);
	printf("failed %d share %d", kind, share);
	uint16_t port = name(s, 0);
	if (!port) exit(7);
	for (int other = 0; other < 8; other++) {
		int v4 = other == 5 || other == 6;
		printf(" bind%d", other);
		for (int opt = 0; opt < 3; opt++) {
			int t = socket(v4 ? AF_INET : AF_INET6, SOCK_STREAM, 0);
			if ((other == 4 || other == 7) && setsockopt(t, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof yes)) exit(8);
			if (opt && setsockopt(t, SOL_SOCKET, opt == 1 ? SO_REUSEADDR : SO_REUSEPORT, &yes, sizeof yes)) exit(9);
			struct sockaddr_in6 a = addr(other == 7 ? any : other >= 4 ? loop : other, port, 0);
			struct sockaddr_in b = {.sin_len=sizeof b, .sin_family=AF_INET, .sin_port=port,
				.sin_addr.s_addr=other == 5 ? htonl(INADDR_LOOPBACK) : 0};
			struct sockaddr *dst = v4 ? (void *)&b : (void *)&a;
			printf(" %d", result(bind(t, dst, dst->sa_len)));
			close(t);
		}
	}
	puts("");
	close(s);
}

// Destination port zero exercises validation without sending traffic.
static void scopes(void) {
	const char *ips[] = {"::", "::ffff:0.0.0.0", "::ffff:127.0.0.2", "fe80::1234", "fe80::1", "fe80:1::1",
		"ff02::1", "::ffff:224.0.0.1", "::ffff:255.255.255.255"};
	for (unsigned i = 0; i < sizeof ips/sizeof *ips; i++) {
		printf("%s", ips[i]);
		for (int k = 0; k < 3; k++) {
			struct sockaddr_in6 a = addr(loop, 0, k == 2 ? UINT32_MAX : (uint32_t)k);
			if (inet_pton(AF_INET6, ips[i], &a.sin6_addr) != 1) exit(10);
			int s = socket(AF_INET6, SOCK_STREAM, 0);
			printf(" bind %d", result(bind(s, (void *)&a, sizeof a)));
			close(s);
			s = socket(AF_INET6, SOCK_STREAM, 0);
			printf(" connect %d", result(connect(s, (void *)&a, sizeof a)));
			printf(" port %d", !!name(s, 0));
			close(s);
		}
		puts("");
	}
}

// Two different loopback addresses can listen on the same port.
// Accept on the intended one and check both ends' names and scope IDs.
static void link_listeners(int wildcard) {
	int listeners[2];
	uint16_t port = 0;
	printf("listeners %s", wildcard ? "wildcard" : "specific");
	for (int i = 0; i < (wildcard ? 1 : 2); i++) {
		int l = socket(AF_INET6, SOCK_STREAM, 0);
		struct sockaddr_in6 a = addr(wildcard ? any : i ? linklo : loop, port, i);
		if (bind(l, (void *)&a, sizeof a) || listen(l, 2)) exit(12);
		port = name(l, 0);
		listeners[i] = l;
	}
	puts("");
	for (int i = 0; i < 2; i++) {
		for (int source = -1; source < 2; source++) {
			int s = socket(AF_INET6, SOCK_STREAM, 0);
			if (source >= 0 && setup(s, source ? linklo : loop, 0, source)) exit(13);
			struct sockaddr_in6 dst = addr(i ? linklo : loop, port, i);
			if (connect(s, (void *)&dst, sizeof dst)) exit(14);
			struct sockaddr_in6 a;
			socklen_t n = sizeof a;
			int t = accept(listeners[wildcard ? 0 : i], (void *)&a, &n);
			if (t < 0) exit(15);
			printf("source %d destination %d accepted %d/%u", source, i,
			       IN6_IS_ADDR_LINKLOCAL(&a.sin6_addr) != 0, a.sin6_scope_id);
			name(s, 0); name(s, 1); name(t, 0); name(t, 1);
			puts("");
			close(t); close(s);
		}
	}
	close(listeners[0]);
	if (!wildcard) close(listeners[1]);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	uint16_t p4, p6;
	int v4 = listener(0, &p4), v6 = listener(1, &p6);
	for (int mode = 0; mode < 10; mode++) {
		for (int to = loop; to <= any; to++) {
			int s = socket(AF_INET6, SOCK_STREAM, 0);
			int r = setup(s, mode%5, mode >= 5, mode == any ? UINT32_MAX : 1);
			printf("mode %d setup %d", mode, r);
			uint16_t port = name(s, 0);
			printf(" port %d to %d", !!port, to);
			for (int i = 0; i < 2; i++) {
				int which = i == 0 ? to : to == mapped ? loop : mapped;
				struct sockaddr_in6 dst = addr(which, which == mapped ? p4 : p6, UINT32_MAX);
				int c = result(connect(s, (void *)&dst, sizeof dst));
				printf(" connect %d", c);
				uint16_t after = name(s, 0);
				printf(" kept %d", after == port);
				if (!c) {
					int t = accept(which == mapped ? v4 : v6, NULL, NULL);
					if (t < 0) exit(4);
					name(s, 1);
					close(t);
					break;
				}
			}
			puts("");
			close(s);
		}
	}
	// Conversion of a mapped address supplies AF_INET, including for
	// connectx. The same familyless IPv6 sockaddr is rejected directly.
	for (int kind = loop; kind <= any; kind++) {
		for (int strict = 0; strict < 2; strict++) {
			int s = socket(AF_INET6, SOCK_STREAM, 0);
			struct sockaddr_in6 a = addr(kind, kind == mapped ? p4 : p6, 0);
			a.sin6_family = AF_UNSPEC;
			sa_endpoints_t ep = {.sae_dstaddr=(void *)&a, .sae_dstaddrlen=sizeof a};
			int r = result(strict ? connectx(s, &ep, 0, 0, NULL, 0, NULL, NULL) : connect(s, (void *)&a, sizeof a));
			printf("familyless %d connectx %d result %d", kind, strict, r);
			printf(" port %d\n", !!name(s, 0));
			if (!r) {
				int t = accept(kind == mapped ? v4 : v6, NULL, NULL);
				if (t < 0) exit(11);
				close(t);
			}
			close(s);
		}
	}
	close(v4); close(v6);
	for (int mode = 0; mode < 10; mode++) {
		int s = socket(AF_INET6, SOCK_STREAM, 0);
		printf("retry %d setup %d", mode, setup(s, mode%5, mode >= 5, 0));
		for (int next = loop; next <= plain; next++) printf(" %d", setup(s, next, 1, 0));
		puts("");
		close(s);
	}
	for (int i = loop; i <= plain; i++) {
		sharing(i, 0);
		sharing(i, 1);
	}
	scopes();
	link_listeners(0);
	link_listeners(1);
	return 0;
}
