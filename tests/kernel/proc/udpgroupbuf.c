// Keep groups and sends on lo0, with zero TTL or hop limit. Compare
// copies made before and after a unicast send reserves header space.
#include "socketinfo.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <net/if.h>
#include <poll.h>
#ifndef SO_NUMRCVPKT
#define SO_NUMRCVPKT 0x1112
#endif

static struct record info(int fd) {
	struct record rec;
	if (query(3, fd, &rec, sizeof rec) != sizeof rec || rec.info != 1) exit(1);
	return rec;
}

static void opt(int fd, int level, int type, const void *data, socklen_t size) {
	if (setsockopt(fd, level, type, data, size)) exit(2);
}

static char data[8192];
static void put(int s, struct sockaddr *a, int len) {
	if (sendto(s, data, len, 0, a, a->sa_len) != len) exit(3);
}

static void take(int r, int len) {
	struct pollfd fd = {r, POLLIN, 0};
	if (poll(&fd, 1, 500) != 1) exit(4);
	struct buffer b = info(r).receive;
	printf(" %u/%u", b.count, b.memory);
	if (recv(r, data, sizeof data, 0) != len) exit(5);
}

static void run(int six, int stamp, int warm) {
	unsigned iface = if_nametoindex("lo0");
	if (!iface) exit(6);
	int af = six ? AF_INET6 : AF_INET;
	int r = socket(af, SOCK_DGRAM, 0), s = socket(af, SOCK_DGRAM, 0);
	struct sockaddr_in a4 = {sizeof a4, AF_INET};
	struct sockaddr_in6 a6 = {sizeof a6, AF_INET6};
	struct sockaddr *a = six ? (void *)&a6 : (void *)&a4;
	socklen_t n = a->sa_len;
	if (r < 0 || s < 0 || bind(r, a, n) || getsockname(r, a, &n)) exit(7);
	if (stamp) opt(r, SOL_SOCKET, SO_TIMESTAMP, &stamp, 4);
	struct record before = info(r);
	struct sockaddr_in local4 = {sizeof local4, AF_INET, a4.sin_port, {htonl(INADDR_LOOPBACK)}};
	struct sockaddr_in6 local6 = {sizeof local6, AF_INET6, 0, 0, IN6ADDR_LOOPBACK_INIT};
	if (six) {
		if (bind(s, (void *)&local6, sizeof local6)) exit(8);
		local6.sin6_port = a6.sin6_port;
		int zero = 0;
		opt(s, IPPROTO_IPV6, IPV6_MULTICAST_IF, &iface, 4);
		opt(s, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &zero, 4);
		inet_pton(AF_INET6, "ff02::114", &a6.sin6_addr);
		a6.sin6_scope_id = iface;
		struct ipv6_mreq join = {a6.sin6_addr, iface};
		opt(r, IPPROTO_IPV6, IPV6_JOIN_GROUP, &join, sizeof join);
	} else {
		unsigned char zero = 0;
		opt(s, IPPROTO_IP, IP_MULTICAST_IF, &local4.sin_addr, 4);
		opt(s, IPPROTO_IP, IP_MULTICAST_TTL, &zero, 1);
		inet_pton(AF_INET, "239.255.13.79", &a4.sin_addr);
		struct ip_mreq join = {a4.sin_addr, local4.sin_addr};
		opt(r, IPPROTO_IP, IP_ADD_MEMBERSHIP, &join, sizeof join);
	}
	struct record after = info(r);
	if (memcmp(&before, &after, sizeof before)) exit(9);
	printf("v%d stamp %d warm %d", six ? 6 : 4, stamp, warm);
	if (warm) {
		put(s, six ? (void *)&local6 : (void *)&local4, 1);
		take(r, 1);
	}
	putchar('\n');
	int sizes[] = {0, 1, 32, 33, 48, 49, 80, 81, 236, 237, 240, 241, 256, 257,
		288, 289, 1999, 2000, 2016, 2017, 2048, 2049, 4044, 4045, 4064, 4065, 4096, 4097};
	for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++) {
		printf("%d", sizes[i]);
		put(s, a, sizes[i]);
		take(r, sizes[i]);
		putchar('\n');
	}
	int room = 4096;
	opt(r, SOL_SOCKET, SO_RCVBUF, &room, 4);
	for (int i = 0; i < 96; i++) put(s, a, 33);
	usleep(10000);
	int packets;
	n = sizeof packets;
	if (getsockopt(r, SOL_SOCKET, SO_NUMRCVPKT, &packets, &n)) exit(10);
	struct buffer b = info(r).receive;
	printf("full %d %u/%u\n", packets, b.count, b.memory);
	close(s);
	close(r);
}

int main(void) {
	for (int six = 0; six < 2; six++) {
		run(six, 0, 0);
		run(six, 0, 1);
		run(six, 1, 0);
	}
}
