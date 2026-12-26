// sbspace compares the *next* record with the free bytes and remaining
// mbuf budget. Check loss, partial reads, peeking and live SO_RCVBUF
// changes on localhost. SO_NUMRCVPKT counts empty datagrams too.
#include "socketinfo.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>

#ifndef SO_NUMRCVPKT
#define SO_NUMRCVPKT 0x1112
#endif

static int getint(int s, int option) {
	int value;
	socklen_t n = sizeof value;
	if (getsockopt(s, SOL_SOCKET, option, &value, &n) || n != sizeof value) exit(1);
	return value;
}

static int setint(int s, int option, int value) {
	return setsockopt(s, SOL_SOCKET, option, &value, sizeof value) ? -errno : 0;
}

static void makepair(int six, int *r, int *s) {
	int af = six ? AF_INET6 : AF_INET;
	*r = socket(af, SOCK_DGRAM, 0);
	*s = socket(af, SOCK_DGRAM, 0);
	if (*r < 0 || *s < 0) exit(2);
	struct sockaddr_in v4 = {sizeof v4, AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
	struct sockaddr_in6 v6 = {sizeof v6, AF_INET6, 0, 0, IN6ADDR_LOOPBACK_INIT};
	struct sockaddr *a = six ? (void *)&v6 : (void *)&v4;
	socklen_t n = a->sa_len;
	if (bind(*r, a, n) || getsockname(*r, a, &n) || connect(*s, a, n)) exit(3);
}

static void put(int s, int len, int times) {
	char data[4097] = {0};
	for (int i = 0; i < times; i++) {
		if (send(s, data, len, 0) != len) exit(4);
		if (i % 32 == 31) usleep(1000);
	}
	// Loopback delivery is asynchronous on the Mac, including drops.
	usleep(10000);
}

static int state(int r) {
	struct record rec;
	int packets = getint(r, SO_NUMRCVPKT);
	if (query(3, r, &rec, sizeof rec) != sizeof rec) exit(5);
	struct buffer b = rec.receive;
	printf(" %d/%u/%u", packets, b.count, b.memory);
	if (b.high != (unsigned)getint(r, SO_RCVBUF) || b.max != b.high * 8) exit(6);
	return packets;
}

static void fill(int six, int room, int len, int times, int stamp) {
	int r, s;
	makepair(six, &r, &s);
	if (setint(r, SO_RCVBUF, room) || (stamp && setint(r, SO_TIMESTAMP, 1))) exit(7);
	printf("%s room %d len %d stamp %d", six ? "v6" : "v4", room, len, stamp);
	put(s, len, times);
	int n = state(r);
	if (n) {
		char byte;
		if (recv(r, &byte, 1, MSG_DONTWAIT | MSG_PEEK) < 0 || getint(r, SO_NUMRCVPKT) != n) exit(8);
		if (recv(r, &byte, 1, MSG_DONTWAIT) < 0 || getint(r, SO_NUMRCVPKT) != n-1) exit(9);
		put(s, len, 1);
		state(r);
	}
	printf("\n");
	close(r);
	close(s);
}

static void resize(int six) {
	int r, s;
	makepair(six, &r, &s);
	printf("resize %d", six);
	put(s, 100, 2);
	state(r);
	if (setint(r, SO_RCVLOWAT, 100) || setint(r, SO_RCVBUF, 32)) exit(10);
	printf(" low %d", getint(r, SO_RCVLOWAT));
	put(s, 1, 1);
	state(r);
	if (setint(r, SO_RCVBUF, 4096)) exit(11);
	put(s, 1, 1);
	state(r);
	printf("\n");
	close(r);
	close(s);
}

// A failed append can still start flow tracking. Inspect the first
// packet that fits after growing an undersized receive buffer.
static void dropped(int six) {
	int r, s;
	makepair(six, &r, &s);
	if (setint(r, SO_RCVBUF, 15)) exit(12);
	printf("drop %d", six);
	put(s, 0, 1);
	state(r);
	if (setint(r, SO_RCVBUF, 4096)) exit(13);
	put(s, 0, 1);
	state(r);
	putchar('\n');
	close(r);
	close(s);
}

static void limits(int which) {
	int r = socket(AF_INET, SOCK_DGRAM, 0);
	int vals[] = {-1, 0, 1, 8388608, 8388609, 8388608, 256, 8388609};
	printf("%s", which == SO_RCVBUF ? "rcvbuf" : "sndbuf");
	for (unsigned i = 0; i < sizeof vals / sizeof *vals; i++) {
		int result = setint(r, which, vals[i]);
		printf(" %d/%d", result, getint(r, which));
	}
	putchar('\n');
	close(r);
}

int main(void) {
	limits(SO_RCVBUF);
	limits(SO_SNDBUF);
	for (int six = 0; six < 2; six++) {
		int addr = six ? 28 : 16;
		fill(six, addr-1, 0, 2, 0);
		fill(six, addr, 0, 2, 0);
		fill(six, addr+1, 1, 2, 0);
		fill(six, addr+28, 1, 2, 1);
		fill(six, addr+29, 1, 2, 1);
		fill(six, 132, 1, 8, 0);
		fill(six, 133, 1, 8, 0);
		fill(six, 4096, 0, 96, 0);
		fill(six, 4096, 1, 96, 0);
		fill(six, 4096, 1, 96, 1);
		fill(six, 4096, 300, 32, 0);
		fill(six, 8192, 4097, 4, 0);
		fill(six, 32768, 1, 512, 0);
		fill(six, 262144, 1, 1025, 0);
		resize(six);
		dropped(six);
	}
}
