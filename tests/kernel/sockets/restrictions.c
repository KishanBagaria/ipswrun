// restrictions: SO_RESTRICTIONS, the deny flags Network.framework sets on a socket it makes: which
// are kept, that none comes off again, and what a socket that has one is refused.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef SO_RESTRICTIONS
#define SO_RESTRICTIONS 0x1081
#endif

static void kept(const char *what, int s) {
	unsigned v = 0xdead;
	socklen_t n = sizeof v;
	int r = getsockopt(s, SOL_SOCKET, SO_RESTRICTIONS, &v, &n);
	printf("%s: %s 0x%x size %d\n", what, r ? strerror(errno) : "kept as", r ? 0 : v, (int)n);
}

static void set(const char *what, int s, unsigned v, socklen_t n) {
	unsigned long long w = v;
	int r = setsockopt(s, SOL_SOCKET, SO_RESTRICTIONS, &w, n);
	printf("%s: %s\n", what, r ? strerror(errno) : "0");
}

static socklen_t loopback(struct sockaddr_storage *a, int six) {
	socklen_t n = six ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
	memset(a, 0, sizeof *a);
	a->ss_len = n, a->ss_family = six ? AF_INET6 : AF_INET;
	if (six) ((struct sockaddr_in6 *)a)->sin6_addr = in6addr_loopback;
	else ((struct sockaddr_in *)a)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	return n;
}

static void result(const char *what, int r) { printf("%s: %s\n", what, r < 0 ? strerror(errno) : "0"); }

static void named(const char *what, int s) {
	struct sockaddr_storage a;
	socklen_t n = sizeof a;
	getsockname(s, (void *)&a, &n);
	printf("%s: port %s\n", what, ((struct sockaddr_in *)&a)->sin_port ? "given" : "none");
}

int main(void) {
	const int kinds[] = {SOCK_STREAM, SOCK_DGRAM};
	for (int six = 0; six < 2; six++) {
		for (int k = 0; k < 2; k++) {
			int type = kinds[k];
			printf("-- %s of the %s domain\n", type == SOCK_STREAM ? "TCP" : "UDP", six ? "newer" : "older");
			int s = socket(six ? AF_INET6 : AF_INET, type, 0);
			kept("new", s);
			set("of 1 byte, deny in", s, 1, 1), kept("then", s);
			set("of 0 bytes", s, 1, 0), kept("then", s);
			set("deny in", s, 1, 4), kept("then", s);
			set("none", s, 0, 4), kept("then", s);
			set("of 8 bytes, deny out", s, 2, 8), kept("then", s);
			set("0x40000004", s, 0x40000004, 4), kept("then", s);
			set("0x10", s, 0x10, 4), kept("then", s);
			set("all", s, ~0u, 4), kept("then", s);
			close(s);

			// Denied coming in: listening is refused; denied going out: connecting, but not sending.
			struct sockaddr_storage a;
			socklen_t n = loopback(&a, six);
			s = socket(six ? AF_INET6 : AF_INET, type, 0);
			set("deny in", s, 1, 4);
			result("bind", bind(s, (void *)&a, n));
			result("listen", listen(s, 4));
			if (type == SOCK_STREAM) result("listen again", listen(s, 4));
			close(s);
			int l = socket(six ? AF_INET6 : AF_INET, type, 0);
			bind(l, (void *)&a, n);
			if (type == SOCK_STREAM) listen(l, 4);
			socklen_t m = sizeof a;
			getsockname(l, (void *)&a, &m);
			s = socket(six ? AF_INET6 : AF_INET, type, 0);
			set("deny out", s, 2, 4);
			result("connect to no address", connect(s, NULL, 0));
			result("connect", connect(s, (void *)&a, n));
			if (type == SOCK_DGRAM) result("sendto", (int)sendto(s, "x", 1, 0, (void *)&a, n));
			close(s);
			// Refused before the address it is to be sent from is taken.
			s = socket(six ? AF_INET6 : AF_INET, type, 0);
			set("deny out", s, 2, 4);
			struct sockaddr_storage from;
			loopback(&from, six);
			sa_endpoints_t ep = {.sae_srcaddr = (void *)&from, .sae_srcaddrlen = n, .sae_dstaddr = (void *)&a, .sae_dstaddrlen = n};
			result("connectx from an address", connectx(s, &ep, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, NULL));
			named("then", s);
			close(s);
			s = socket(six ? AF_INET6 : AF_INET, type, 0);
			result("connect first", connect(s, (void *)&a, n));
			set("then deny out", s, 2, 4);
			result("send", (int)send(s, "x", 1, 0));
			if (type == SOCK_DGRAM) {
				ep.sae_srcaddr = NULL, ep.sae_srcaddrlen = 0;
				result("connectx again", connectx(s, &ep, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, NULL));
				result("send", (int)send(s, "x", 1, 0));
			} else {
				// What a listener is denied, the one it accepts is not given.
				int c = accept(l, NULL, NULL);
				kept("accepted", c);
				close(c);
			}
			close(s), close(l);
			if (type == SOCK_STREAM) {
				l = socket(six ? AF_INET6 : AF_INET, type, 0);
				set("listener denied out", l, 2, 4);
				result("bind", bind(l, (void *)&a, n));
				result("listen", listen(l, 4));
				s = socket(six ? AF_INET6 : AF_INET, type, 0);
				result("connect to it", connect(s, (void *)&a, n));
				int c = accept(l, NULL, NULL);
				kept("accepted", c);
				close(c), close(s), close(l);
			}
		}
	}
	printf("-- local stream\n");
	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	kept("new", s);
	set("deny in and out", s, 3, 4), kept("then", s);
	struct sockaddr_un u = {.sun_family = AF_UNIX};
	const char *tmp = getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp";
	snprintf(u.sun_path, sizeof u.sun_path, "%s/restrictions.%d", tmp, (int)getpid());
	u.sun_len = sizeof u;
	result("bind", bind(s, (void *)&u, sizeof u));
	result("listen", listen(s, 4));
	unlink(u.sun_path);
	close(s);
	// Refused before it is looked at whether there is a name, or anything at the one connected to.
	s = socket(AF_UNIX, SOCK_STREAM, 0);
	set("unnamed, deny in", s, 1, 4);
	result("listen", listen(s, 4));
	close(s);
	s = socket(AF_UNIX, SOCK_STREAM, 0);
	set("deny out", s, 2, 4);
	result("connect to nothing there", connect(s, (void *)&u, sizeof u));
	sa_endpoints_t ep = {.sae_dstaddr = (void *)&u, .sae_dstaddrlen = sizeof u};
	result("connectx", connectx(s, &ep, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, NULL));
	close(s);
	// A listener denied going out, and the one it accepts.
	int l = socket(AF_UNIX, SOCK_STREAM, 0);
	set("listener denied out", l, 2, 4);
	bind(l, (void *)&u, sizeof u), listen(l, 4);
	s = socket(AF_UNIX, SOCK_STREAM, 0);
	result("connect to it", connect(s, (void *)&u, sizeof u));
	int c = accept(l, NULL, NULL);
	kept("accepted", c);
	close(c), close(s), close(l);
	unlink(u.sun_path);

	printf("-- local datagram\n");
	l = socket(AF_UNIX, SOCK_DGRAM, 0);
	bind(l, (void *)&u, sizeof u);
	s = socket(AF_UNIX, SOCK_DGRAM, 0);
	set("deny in", s, 1, 4), kept("then", s);
	result("listen", listen(s, 4));
	close(s);
	s = socket(AF_UNIX, SOCK_DGRAM, 0);
	result("connect first", connect(s, (void *)&u, sizeof u));
	set("then deny out", s, 2, 4);
	result("connect again", connect(s, (void *)&u, sizeof u));
	result("connectx", connectx(s, &ep, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, NULL));
	result("send", (int)send(s, "x", 1, 0));
	close(s), close(l);
	unlink(u.sun_path);
	return 0;
}
