// Observe the sender's cached loopback headroom through socket_fdinfo.
// Each size starts on a new route. Packets stay queued across option
// changes in controls(), so the first charge must survive the second.
#include "socketinfo.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>

struct pair {
	int receiver, sender;
	struct sockaddr_storage to;
};

static void set(int fd, int level, int option, int value) {
	if (setsockopt(fd, level, option, &value, sizeof(value))) exit(1);
}

static struct pair openpair(int kind, int bind_sender) {
	int af = kind ? AF_INET6 : AF_INET;
	struct pair p = {socket(af, SOCK_DGRAM, 0), socket(af, SOCK_DGRAM, 0)};
	if (p.receiver < 0 || p.sender < 0) exit(2);
	struct sockaddr *a = (void *)&p.to;
	a->sa_family = af;
	if (kind) {
		a->sa_len = sizeof(struct sockaddr_in6);
		inet_pton(af, kind == 2 ? "::ffff:127.0.0.1" : "::1", &((struct sockaddr_in6 *)a)->sin6_addr);
	} else {
		a->sa_len = sizeof(struct sockaddr_in);
		((struct sockaddr_in *)a)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	}
	socklen_t n = a->sa_len;
	if (bind_sender && bind(p.sender, a, n)) exit(3);
	if (bind(p.receiver, a, n) || getsockname(p.receiver, a, &n) || connect(p.sender, a, n)) exit(4);
	set(p.sender, SOL_SOCKET, SO_SNDBUF, 70000);
	return p;
}

static struct buffer info(int fd) {
	struct record r;
	if (query(3, fd, &r, sizeof(r)) != sizeof(r) || r.info != 1) exit(5);
	return r.receive;
}

static char data[65507];
static void sendone(struct pair p, int len, int drain) {
	unsigned before = info(p.receiver).count;
	if (write(p.sender, data, len) != len) exit(6);
	struct pollfd ready = {p.receiver, POLLIN, 0};
	if (poll(&ready, 1, 1000) != 1) exit(7);
	struct buffer b = info(p.receiver);
	for (int i = 0; b.count == before && i < 100; i++) {
		usleep(1000);
		b = info(p.receiver);
	}
	if (b.count == before) exit(8);
	printf(" %u/%u", b.count, b.memory);
	if (drain && recv(p.receiver, data, sizeof(data), 0) != len) exit(9);
}

static void finish(struct pair p) {
	if (close(p.receiver) || close(p.sender)) exit(10);
	putchar('\n');
}

static void controls(int kind) {
	struct pair p = openpair(kind, 0);
	int r = p.receiver;
	printf("controls %d", kind);
	set(r, SOL_SOCKET, SO_TIMESTAMP, 1);
	set(r, SOL_SOCKET, 0x40000, 1); // SO_TIMESTAMP_CONTINUOUS
	sendone(p, 1, 0);
	if (kind) {
		int opts[] = {35, 37, 61};
		for (int i = 0; i < 3; i++) set(r, IPPROTO_IPV6, opts[i], 1);
	} else {
		int opts[] = {7, 20, 24, 26, 27};
		for (int i = 0; i < 5; i++) set(r, IPPROTO_IP, opts[i], 1);
	}
	sendone(p, 289, 0);
	if (recv(r, data, sizeof(data), 0) != 1) exit(11);
	struct buffer b = info(r);
	printf(" left %u/%u", b.count, b.memory);
	finish(p);
}

static void mixtures(int first, int bytes) {
	struct pair endpoints[] = {openpair(1, 0), openpair(2, 0)};
	int s = socket(AF_INET6, SOCK_DGRAM, 0);
	int order[] = {first, !first, !first, first, first};
	printf("sendto %s bytes %d", first ? "mapped" : "v6", bytes);
	for (unsigned i = 0; i < sizeof order / sizeof *order; i++) {
		struct pair p = endpoints[order[i]];
		struct sockaddr *a = (void *)&p.to;
		if (sendto(s, data, bytes, 0, a, a->sa_len) != bytes) {perror("sendto");exit(13);}
		struct pollfd fd = {p.receiver, POLLIN, 0};
		if (poll(&fd, 1, 1000) != 1) exit(14);
		struct buffer b = info(p.receiver);
		printf(" %u/%u", b.count, b.memory);
		if (recv(p.receiver, data, sizeof(data), 0) != bytes) exit(15);
	}
	for (int i = 0; i < 2; i++) {
		close(endpoints[i].receiver);
		close(endpoints[i].sender);
	}
	close(s);
	putchar('\n');
}

int main(void) {
	for (int i = 0; i < 2; i++) {
		mixtures(i, 237);
		mixtures(i, 257);
	}

	int sizes[] = {0, 1, 28, 29, 32, 33, 48, 49, 80, 81, 236, 237, 240, 241, 256, 257,
		288, 289, 1996, 1997, 1999, 2000, 2016, 2017, 2048, 2049, 4044, 4045, 4064,
		4065, 4096, 4097, 8192, 16336, 16337, 16353, 16356, 16357, 32768, 49152, 65507};
	for (int k = 0; k < 3; k++) {
		for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++) {
			struct pair p = openpair(k, 0);
			printf("kind %d bytes %d", k, sizes[i]);
			sendone(p, sizes[i], 1);
			sendone(p, sizes[i], 1);
			finish(p);
		}
		for (int bound = 0; bound < 2; bound++) {
			struct pair p = openpair(k, bound);
			printf("reconnect %d bound %d", k, bound);
			sendone(p, 1, 1);
			sendone(p, k == 1 ? 237 : 257, 1);
			struct sockaddr *a = (void *)&p.to;
			if (disconnectx(p.sender, 0, 0) || connect(p.sender, a, a->sa_len)) exit(12);
			sendone(p, k == 1 ? 237 : 257, 1);
			finish(p);
		}
		if (k != 2) controls(k);
	}
}
