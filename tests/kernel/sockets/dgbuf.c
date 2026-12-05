// How much a datagram socket of the local domain is told to hold (SO_RCVBUF), and how many
// messages then fit where their bytes decide it.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
static int get(int s, int o) { int v = -1; socklen_t l = sizeof v; getsockopt(s, SOL_SOCKET, o, &v, &l); return v; }
static void set(int o, const char *on, long long v, socklen_t len) {
	int s = socket(AF_UNIX, SOCK_DGRAM, 0);
	int r = setsockopt(s, SOL_SOCKET, o, &v, len);
	printf("%s to %lld in %u bytes: %d (errno %d), then send %d receive %d\n", on, v, len, r, r ? errno : 0, get(s, SO_SNDBUF), get(s, SO_RCVBUF));
	close(s);
}
static void fill(int room, int size) {
	int s[2]; socketpair(AF_UNIX, SOCK_DGRAM, 0, s);
	if (room) setsockopt(s[1], SOL_SOCKET, SO_RCVBUF, &room, 4);
	fcntl(s[0], F_SETFL, O_NONBLOCK);
	static char b[70000]; int n = 0, e = 0;
	for (; n < 100000; n++) if (send(s[0], b, size, 0) < 0) { e = errno; break; }
	printf("room %d (said %d), messages of %d: %d fit, then errno %d\n", room, get(s[1], SO_RCVBUF), size, n, e);
	close(s[0]); close(s[1]);
}
int main(void) {
	long long vs[] = {0, 1, -1, 2048, 4096, 65536, 1 << 20, 6 << 20, 8 << 20, (8 << 20) + 1, 64 << 20};
	for (int i = 0; i < 11; i++) set(SO_RCVBUF, "receive", vs[i], 4);
	set(SO_RCVBUF, "receive", 65536, 8); set(SO_RCVBUF, "receive", 65536 | 1LL << 40, 8); set(SO_RCVBUF, "receive", 65536, 2); set(SO_RCVBUF, "receive", 65536, 0);
	int rooms[] = {0, 4096, 8192, 65536, 1 << 20};
	int sizes[] = {1000, 2048};
	for (int r = 0; r < 5; r++) for (int k = 0; k < 2; k++) fill(rooms[r], sizes[k]);
	return 0;
}
