// What a local socket makes of SO_REUSEADDR, SO_REUSEPORT, SO_NOSIGPIPE and TCP_NODELAY (as
// measured on macOS 27.2.1): the first three are kept, and TCP's is not supported.
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
static void one(int s, const char *what, int level, int opt) {
	int v = -1; socklen_t n = sizeof v;
	int g0 = getsockopt(s, level, opt, &v, &n); int e0 = errno; int before = v;
	int on = 1; errno = 0; int r = setsockopt(s, level, opt, &on, sizeof on); int e = errno;
	v = -1; n = sizeof v; errno = 0; int g = getsockopt(s, level, opt, &v, &n); int eg = errno;
	int off = 0; int r0 = setsockopt(s, level, opt, &off, sizeof off); int v2 = -1; n = sizeof v2; getsockopt(s, level, opt, &v2, &n);
	printf("  %-14s at first %d (%d errno %d); set %d errno %d; then %d (%d errno %d, %u bytes); cleared %d, then %d\n", what, before, g0, g0 ? e0 : 0, r, r ? e : 0, v, g, g ? eg : 0, n, r0, v2);
}
static void all(const char *kind, int s) {
	printf("%s\n", kind);
	one(s, "SO_REUSEADDR", SOL_SOCKET, SO_REUSEADDR);
	one(s, "SO_REUSEPORT", SOL_SOCKET, SO_REUSEPORT);
	one(s, "SO_NOSIGPIPE", SOL_SOCKET, SO_NOSIGPIPE);
	int on = 1; errno = 0; int r = setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
	printf("  %-14s set %d errno %d\n", "TCP_NODELAY", r, r ? errno : 0);
}
int main(void) {
	all("a local stream socket", socket(AF_UNIX, SOCK_STREAM, 0));
	all("a local datagram socket", socket(AF_UNIX, SOCK_DGRAM, 0));
	int p[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, p); all("one of a pair", p[0]);
	return 0;
}
