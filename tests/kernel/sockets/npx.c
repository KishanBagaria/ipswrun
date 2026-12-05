// SO_NP_EXTENSIONS: a socket told that options may be set on it after it was shut down.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#define NPX 0x1083
static void say(int s, const char *what) {
	unsigned v[4] = {0xAAAAAAAA, 0xAAAAAAAA, 0xAAAAAAAA, 0xAAAAAAAA}; socklen_t l = 16;
	int r = getsockopt(s, SOL_SOCKET, NPX, v, &l);
	printf("  %s: %d (errno %d) %u bytes, flags %#x mask %#x\n", what, r, r ? errno : 0, l, v[0], v[1]);
}
static int set(int s, unsigned flags, unsigned mask, socklen_t len) {
	unsigned v[4] = {flags, mask, 0, 0};
	int r = setsockopt(s, SOL_SOCKET, NPX, v, len);
	printf("  set flags %#x mask %#x in %u bytes: %d (errno %d)\n", flags, mask, len, r, r ? errno : 0);
	return r;
}
static void after(int s, const char *what) {
	int one = 1; int r = setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, 4);
	printf("  an option %s: %d (errno %d)\n", what, r, r ? errno : 0);
}
static void one(const char *name, int domain, int type, int pair) {
	int p[2] = {-1, -1};
	if (pair) socketpair(domain, type, 0, p); else p[0] = socket(domain, type, 0);
	int s = p[0];
	printf("%s:\n", name);
	say(s, "at first");
	set(s, 1, 1, 8); say(s, "then");
	set(s, 0, 1, 8); say(s, "then");
	set(s, 1, 0, 8); say(s, "then");
	set(s, 3, 3, 8); say(s, "then");
	set(s, 1, 2, 8);
	set(s, 1, 1, 4); set(s, 1, 1, 16); set(s, 1, 1, 0); say(s, "then");
	set(s, 0, 1, 8);
	if (pair && type == SOCK_STREAM) { // to shut a datagram socket down is not there yet
		shutdown(s, SHUT_RDWR); after(s, "after it was shut down");
		set(s, 1, 1, 8); after(s, "once told so");
		say(s, "at last");
		int q[2]; socketpair(domain, type, 0, q);
		set(q[0], 1, 1, 8); shutdown(q[0], SHUT_RDWR); after(q[0], "of one told so before it was shut down"); say(q[0], "and it says");
		set(q[0], 0, 1, 8); after(q[0], "of one told otherwise again");
		close(q[0]); close(q[1]);
		socketpair(domain, type, 0, q); shutdown(q[0], SHUT_RD); after(q[0], "of one that only receives no more"); close(q[0]); close(q[1]);
		socketpair(domain, type, 0, q); shutdown(q[0], SHUT_WR); after(q[0], "of one that only sends no more"); close(q[0]); close(q[1]);
	}
	close(p[0]); if (p[1] >= 0) close(p[1]);
}
int main(void) {
	one("a stream pair of the local domain", AF_UNIX, SOCK_STREAM, 1);
	one("a datagram pair of the local domain", AF_UNIX, SOCK_DGRAM, 1);
	one("a stream socket of the local domain", AF_UNIX, SOCK_STREAM, 0);
	return 0;
}
