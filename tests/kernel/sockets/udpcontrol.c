// UDP control messages across IPv4, dual-stack and IPv6 sockets.
// Check the source address, the receiver's byte charge and the order,
// types and contents of the metadata. Omit ports and clock values.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

enum { v4, wildcard, mapped, v6 };
enum { oldInfo = 19, oldHops = 20, recvClass = 35, trafficClass = 36,
	recvHops = 37, hopLimit = 47, recvInfo = 61, stampContinuous = 0x40000 };

static int set(int s, int level, int option, int value) {
	return setsockopt(s, level, option, &value, sizeof value) ? errno : 0;
}

static int get(int s, int option) {
	int value;
	socklen_t n = sizeof value;
	return getsockopt(s, IPPROTO_IPV6, option, &value, &n) ? -errno : value;
}

static void formats(void) {
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	printf("v4 gets %d %d %d\n", get(s, IPV6_UNICAST_HOPS), get(s, oldInfo), get(s, oldHops));
	close(s);
	int options[] = {oldInfo, oldHops, recvInfo, recvHops, recvClass};
	for (int i = 0; i < 2; i++) for (int v = 0; v <= 1; v++) {
		int s = socket(AF_INET6, SOCK_DGRAM, 0);
		printf("hops %d old %d=%d", get(s, IPV6_UNICAST_HOPS), options[i], v);
		if (set(s, IPPROTO_IPV6, options[i], v)) exit(2);
		printf(" set");
		for (int j = 2; j < 5; j++) printf(" %d", set(s, IPPROTO_IPV6, options[j], 1));
		printf(" get");
		for (int j = 0; j < 5; j++) printf(" %d", get(s, options[j]));
		if (i == 1 && v) {
			for (int j = 2; j < 4; j++) for (int size = 3; size <= 5; size++) {
				int r = setsockopt(s, IPPROTO_IPV6, options[j], (void *)1, size);
				printf(" bad%d/%d=%d", options[j], size, r < 0 ? errno : 0);
			}
		}
		puts("");
		close(s);
	}
}

static void receive(int r, int limited) {
	struct pollfd wait = {r, POLLIN, 0};
	int ready = poll(&wait, 1, limited ? 100 : 1000);
	if (!ready && limited) {
		printf(" dropped");
		return;
	}
	int q;
	if (ready != 1 || ioctl(r, FIONREAD, &q)) exit(3);
	struct sockaddr_storage src = {0};
	char data[3], address[INET6_ADDRSTRLEN];
	int control[64] = {0};
	struct iovec v = {data, sizeof data};
	struct msghdr msg = {&src, sizeof src, &v, 1, control, sizeof control, 0};
	if (recvmsg(r, &msg, 0) != 3 || memcmp(data, "abc", 3)) exit(4);
	const void *ip = src.ss_family == AF_INET ? (void *)&((struct sockaddr_in *)&src)->sin_addr
		: (void *)&((struct sockaddr_in6 *)&src)->sin6_addr;
	if (!inet_ntop(src.ss_family, ip, address, sizeof address)) exit(5);
	printf(" %s/%u queued %d flags %x", address, msg.msg_namelen, q, msg.msg_flags);
	for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
		printf(" %d/%d/%u", c->cmsg_level, c->cmsg_type, c->cmsg_len);
		if (c->cmsg_level == SOL_SOCKET) continue;
		const unsigned char *p = CMSG_DATA(c);
		putchar('=');
		for (unsigned i = 0; i < c->cmsg_len - CMSG_LEN(0); i++) printf("%02x", p[i]);
	}
}

// Each outgoing control is a Darwin cmsghdr carrying an int.
static void run(int send6, int dest, int connected, int old, int hops, int *control, int length, int room) {
	int s = socket(send6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
	int r = socket(dest == v4 ? AF_INET : AF_INET6, SOCK_DGRAM, 0);
	struct sockaddr_in a = {sizeof a, AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
	struct sockaddr_in6 b = {sizeof b, AF_INET6};
	if (dest == mapped) inet_pton(AF_INET6, "::ffff:127.0.0.1", &b.sin6_addr);
	if (dest == v6) b.sin6_addr = in6addr_loopback;
	void *sa = dest == v4 ? (void *)&a : (void *)&b;
	socklen_t n = dest == v4 ? sizeof a : sizeof b;
	if (bind(r, sa, n) || getsockname(r, sa, &n)) exit(6);
	if (dest == v4) b.sin6_port = a.sin_port;
	else a.sin_port = b.sin6_port;
	if (dest != v6) inet_pton(AF_INET6, "::ffff:127.0.0.1", &b.sin6_addr);
	sa = send6 ? (void *)&b : (void *)&a;
	n = send6 ? sizeof b : sizeof a;

	printf("%d>%s %c%s hops %d", send6 ? 6 : 4, (const char *[]){"4","any","mapped","6"}[dest],
		connected ? 'c' : 'u', old ? " old" : "", hops);
	if (set(r, SOL_SOCKET, SO_TIMESTAMP, 1) || set(r, SOL_SOCKET, stampContinuous, 1)) exit(7);
	if (dest == v4) {
		if (set(r, 0, IP_RECVTOS, 1) || set(r, 0, IP_RECVTTL, 1) || set(r, 0, IP_RECVPKTINFO, 1)) exit(8);
	} else if (set(r, 41, old ? oldInfo : recvInfo, 1) || set(r, 41, old ? oldHops : recvHops, 1)
		|| set(r, 41, recvClass, 1)) exit(9);
	if (send6) {
		printf(" set %d", set(s, 41, IPV6_UNICAST_HOPS, hops));
		if (set(s, 41, trafficClass, 56)) exit(10);
	} else if (set(s, 0, IP_TTL, hops) || set(s, 0, IP_TOS, 44)) exit(11);
	if (connected && connect(s, sa, n)) exit(12);
	if (room) {
		printf(" room %d", room);
		if (set(r, SOL_SOCKET, SO_RCVBUF, room)) exit(13);
	}
	if (control) {
		printf(" control %d", length);
		for (int i = 0; i < 8 && i + 3 < length / 4 && control[i]; i += 4)
			printf(" %d/%d=%d", control[i+1], control[i+2], control[i+3]);
	}
	struct iovec v = {"abc", 3};
	struct msghdr msg = {connected ? NULL : sa, connected ? 0 : n, &v, 1, control, control ? length : 0, 0};
	if (sendmsg(s, &msg, 0) < 0) {
		int err = errno;
		struct sockaddr_in6 src = {0};
		socklen_t size = sizeof src;
		if (getsockname(s, (void *)&src, &size)) exit(14);
		printf(" error %d bound %d", err, !!src.sin6_port);
	} else receive(r, room);
	puts("");
	close(r);
	close(s);
}

// udp6_send checks the address, then udp6_output checks controls,
// the destination port and the connection. Observe binding on errors too.
static void errors(void) {
	int r = socket(AF_INET6, SOCK_DGRAM, 0);
	struct sockaddr_in6 a = {sizeof a, AF_INET6};
	a.sin6_addr = in6addr_loopback;
	socklen_t size = sizeof a;
	if (bind(r, (void *)&a, size) || getsockname(r, (void *)&a, &size)) exit(15);
	int types[] = {trafficClass, hopLimit, 99};
	enum { zero = 6, connected, connectedZero, wrongFamily, badName, longName, shortName };
	const char *cases[] = {"13", "16+13", "14", "16+14", "15", "16+15", "port0", "peer",
		"peer-port0", "family", "bad-name", "long-name", "short-name"};
	for (int i = 0; i < 3; i++) for (int test = 0; test <= shortName; test++) {
		int s = socket(AF_INET6, SOCK_DGRAM, 0);
		struct sockaddr_in6 to = a, src;
		if ((test == connected || test == connectedZero) && connect(s, (void *)&a, size)) exit(16);
		if (test == zero || test == connectedZero) to.sin6_port = 0;
		if (test == wrongFamily) to.sin6_family = AF_INET;
		int n = test < zero ? 13 + test / 2 : test >= badName ? 11 : 16;
		int prefix = test < zero && test % 2;
		int c[] = {16, 41, trafficClass, 8, n, 41, types[i], 256};
		struct iovec v = {"a", 1};
		struct msghdr msg = {test == badName ? (void *)1 : (void *)&to,
			test == longName ? 256 : test == shortName ? 1 : size, &v, 1, c + (prefix ? 0 : 4), n + prefix * 16, 0};
		int err = sendmsg(s, &msg, 0) < 0 ? errno : 0;
		if (getsockname(s, (void *)&src, &size)) exit(17);
		printf("type %d %s error %d bound %d\n", types[i], cases[test], err, !!src.sin6_port);
		close(s);
	}
	close(r);
}

static void mappedTTL(void) {
	int r = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in a = {sizeof a, AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
	socklen_t n = sizeof a;
	if (bind(r, (void *)&a, n) || getsockname(r, (void *)&a, &n) || set(r, 0, IP_RECVTTL, 1)) exit(18);
	struct sockaddr_in6 b = {sizeof b, AF_INET6, a.sin_port};
	inet_pton(AF_INET6, "::ffff:127.0.0.1", &b.sin6_addr);
	for (int prior = 0; prior <= 1; prior++) {
		int s = socket(AF_INET6, SOCK_DGRAM, 0);
		if ((prior && set(s, 41, IPV6_UNICAST_HOPS, 38)) || set(s, 41, IPV6_V6ONLY, 1)
			|| set(s, 41, IPV6_UNICAST_HOPS, 51) || set(s, 41, IPV6_V6ONLY, 0)) exit(19);
		printf("prior %d hops %d", prior, get(s, IPV6_UNICAST_HOPS));
		if (sendto(s, "abc", 3, 0, (void *)&b, sizeof b) != 3) exit(20);
		receive(r, 0);
		puts("");
		close(s);
	}
	close(r);
}

int main(void) {
	formats();
	errors();
	mappedTTL();
	int tos[] = {16, 0, IP_TOS, 124}, tc[] = {16, 41, trafficClass, 104}, unknown[] = {16, 41, 99, 0};
	int *controls[] = {NULL, tos, tc, unknown};
	for (int six = 0; six <= 1; six++) {
		for (int dest = v4; dest <= (six ? v6 : mapped); dest++)
			for (int c = 0; c <= 1; c++) for (int k = 0; k < 4; k++)
				run(six, dest, c, 0, six ? 43 : 41, controls[k], k ? 16 : 0, 0);
	}
	int values[] = {-2, -1, 0, 255, 256};
	for (unsigned i = 0; i < sizeof values / sizeof *values; i++) {
		tc[3] = values[i];
		run(1, v4, 0, 0, values[i], NULL, 0, 0);
		run(1, wildcard, 0, 0, 43, tc, 16, 0);
		run(1, v6, 0, 0, 43, tc, 16, 0);
	}
	int both[] = {16, 41, trafficClass, 104, 16, 41, 0, 27};
	int kinds[] = {trafficClass, hopLimit, oldHops};
	for (int i = 0; i < 3; i++) {
		both[6] = kinds[i];
		run(1, mapped, 0, 1, 43, both, 32, 0);
		run(1, v6, 0, 1, 43, both, 32, 0);
	}
	int padded[258] = {16, 41, trafficClass, 104};
	int sizes[] = {0, 11, 12, 15, 16, 1030, 1031};
	for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++)
		run(1, v6, 0, 0, 43, padded, sizes[i], 0);
	for (int i = 0; i <= 1; i++) {
		run(0, wildcard, 0, 0, 41, NULL, 0, 126 + i);
		run(1, mapped, 0, 0, 43, NULL, 0, 114 + i);
	}
	return 0;
}
