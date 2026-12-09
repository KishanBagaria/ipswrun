// noaddrerr: SO_NOADDRERR, by which smbd says a socket is not to be told its address went away:
// how a TCP socket keeps it.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void kept(const char *what, int s) {
	int v = -1;
	socklen_t n = sizeof v;
	int r = getsockopt(s, SOL_SOCKET, SO_NOADDRERR, &v, &n);
	printf("%s: %s %d size %d\n", what, r ? strerror(errno) : "kept as", r ? 0 : v, (int)n);
}

static void set(const char *what, int s, int v, socklen_t n) {
	int r = setsockopt(s, SOL_SOCKET, SO_NOADDRERR, &v, n);
	printf("%s: %s\n", what, r ? strerror(errno) : "0");
}

int main(void) {
	for (int six = 0; six < 2; six++) {
		printf("-- TCP of the %s domain\n", six ? "newer" : "older");
		int s = socket(six ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
		kept("new", s);
		set("to 1", s, 1, 4), kept("then", s);
		set("to 7", s, 7, 4), kept("then", s);
		set("to 0", s, 0, 4), kept("then", s);
		set("to -1", s, -1, 4), kept("then", s);
		set("of 1 byte, to 0", s, 0, 1), kept("then", s);
		set("of 8 bytes, to 0", s, 0, 8), kept("then", s);
		set("of 0 bytes", s, 1, 0), kept("then", s);
		set("to 1", s, 1, 4);
		// It stays through listening, and one accepted of it is asked too.
		struct sockaddr_storage a = {0};
		socklen_t n = six ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
		a.ss_len = n, a.ss_family = six ? AF_INET6 : AF_INET;
		if (six) ((struct sockaddr_in6 *)&a)->sin6_addr = in6addr_loopback;
		else ((struct sockaddr_in *)&a)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		bind(s, (void *)&a, n), listen(s, 4);
		kept("listening", s);
		socklen_t m = sizeof a;
		getsockname(s, (void *)&a, &m);
		int c = socket(six ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
		printf("connect: %d\n", connect(c, (void *)&a, n));
		int got = accept(s, 0, 0);
		kept("the one accepted", got), kept("the one that connected", c);
		set("the one that connected, to 1", c, 1, 4), kept("then", c);
		close(got), close(c), close(s);
	}
	return 0;
}
