// restrictions: SO_RESTRICTIONS, the deny flags Network.framework sets on a socket it makes: which
// are kept, that none comes off again, and what a socket that has one is refused.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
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

			// Denied coming in: listening is refused; denied going out: connecting and sending.
			struct sockaddr_storage a;
			socklen_t n = loopback(&a, six);
			s = socket(six ? AF_INET6 : AF_INET, type, 0);
			set("deny in", s, 1, 4);
			result("bind", bind(s, (void *)&a, n));
			if (type == SOCK_STREAM) result("listen", listen(s, 4)), result("listen again", listen(s, 4));
			close(s);
			int l = socket(six ? AF_INET6 : AF_INET, type, 0);
			bind(l, (void *)&a, n);
			if (type == SOCK_STREAM) listen(l, 4);
			socklen_t m = sizeof a;
			getsockname(l, (void *)&a, &m);
			s = socket(six ? AF_INET6 : AF_INET, type, 0);
			set("deny out", s, 2, 4);
			result("connect", connect(s, (void *)&a, n));
			if (type == SOCK_DGRAM) result("sendto", (int)sendto(s, "x", 1, 0, (void *)&a, n));
			close(s);
			s = socket(six ? AF_INET6 : AF_INET, type, 0);
			result("connect first", connect(s, (void *)&a, n));
			set("then deny out", s, 2, 4);
			result("send", (int)send(s, "x", 1, 0));
			close(s), close(l);
		}
	}
	printf("-- local stream\n");
	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	kept("new", s);
	set("deny in and out", s, 3, 4), kept("then", s);
	struct sockaddr_un u = {.sun_family = AF_UNIX};
	snprintf(u.sun_path, sizeof u.sun_path, "/tmp/restrictions.%d", (int)getpid());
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
	close(s);
	return 0;
}
