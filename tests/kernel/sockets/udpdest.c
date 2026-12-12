// UDP destination validation. All nonzero destination ports belong to our
// own loopback receivers. Print errno, local address and peer after each call.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

enum { v4, v6, mapped, only6 };
enum { fresh, bound, joined };
static const char *names[] = {"v4", "v6", "mapped", "only6"};
static uint16_t ports[2];
static int servers[2];

static int open_udp(int kind) {
	int fd = socket(kind == v4 ? AF_INET : AF_INET6, SOCK_DGRAM, 0), yes = 1;
	if (fd < 0) exit(1);
	if (kind == only6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof yes)) exit(2);
	return fd;
}

static struct sockaddr *loop(struct sockaddr_storage *space, int kind, uint16_t port) {
	memset(space, 0, sizeof *space);
	if (kind == v4) {
		struct sockaddr_in *a = (void *)space;
		a->sin_len = sizeof *a;
		a->sin_family = AF_INET;
		a->sin_port = port;
		a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	} else {
		struct sockaddr_in6 *a = (void *)space;
		a->sin6_len = sizeof *a;
		a->sin6_family = AF_INET6;
		a->sin6_port = port;
		if (inet_pton(AF_INET6, kind == mapped ? "::ffff:127.0.0.1" : "::1", &a->sin6_addr) != 1) exit(3);
	}
	return (void *)space;
}

static char name(int fd, int peer) {
	struct sockaddr_storage storage;
	struct sockaddr *a = (void *)&storage;
	socklen_t n = sizeof storage;
	if (peer ? getpeername(fd, a, &n) : getsockname(fd, a, &n)) {
		if (peer && errno == ENOTCONN) return '-';
		exit(4);
	}
	if (!((struct sockaddr_in *)a)->sin_port) return '0';
	if (a->sa_family == AF_INET) return ((struct sockaddr_in *)a)->sin_addr.s_addr ? '4' : '*';
	struct in6_addr *ip = &((struct sockaddr_in6 *)a)->sin6_addr;
	if (IN6_IS_ADDR_V4MAPPED(ip)) return 'm';
	return IN6_IS_ADDR_UNSPECIFIED(ip) ? '*' : '6';
}

static uint16_t port(int kind) { return ports[kind == v4 || kind == mapped ? v4 : v6]; }

static void attempt(int kind, int state, int dest, int family, int size, int zero, int send) {
	int s = open_udp(kind);
	struct sockaddr_storage space[2] = {0};
	struct sockaddr *a = loop(space, kind, state == joined ? port(kind) : 0);
	if (state == bound && bind(s, a, a->sa_len)) exit(5);
	if (state == joined && connect(s, a, a->sa_len)) exit(6);
	a = loop(space, dest, zero ? 0 : port(dest));
	a->sa_family = family;
	if (family < 0) a = NULL;
	int r = send ? sendto(s, "x", 1, 0, a, size) : connect(s, a, size);
	if (r < 0) r = -errno;
	printf(" %d/%c%c", r, name(s, 0), name(s, 1));
	if (!send && r == 0 && kind == only6 && dest == mapped) {
		r = sendto(s, "y", 1, 0, NULL, 0);
		printf("write%d", r < 0 ? -errno : r);
	}
	if (r == 1 && !zero) {
		char c;
		struct pollfd receiver = {servers[dest == v6 ? v6 : v4], POLLIN, 0};
		poll(&receiver, 1, 200);
		int got = recv(receiver.fd, &c, 1, MSG_DONTWAIT);
		printf("got%d", got < 0 ? -errno : got);
	}
	close(s);
}

int main(void) {
	for (int k = v4; k <= v6; k++) {
		struct sockaddr_storage storage;
		struct sockaddr *a = loop(&storage, k, 0);
		servers[k] = open_udp(k);
		socklen_t n = a->sa_len;
		if (bind(servers[k], a, n) || getsockname(servers[k], a, &n)) return 7;
		ports[k] = ((struct sockaddr_in *)a)->sin_port;
	}
	int sizes[] = {0, 1, 2, 8, 15, 16, 17, 21, 23, 24, 27, 28, 29, 128, 129, 255, 256};
	int families[] = {-1, AF_UNSPEC, AF_INET, AF_INET6, AF_UNIX, 255};
	for (int state = bound; state <= joined; state++) {
		printf("mapped state%d reconnect zero", state);
		for (unsigned j = 0; j < sizeof sizes / sizeof *sizes; j++)
			attempt(mapped, state, v6, AF_INET6, sizes[j], 1, 0);
		putchar('\n');
	}
	for (int k = v4; k <= only6; k++) {
		int family = k == v4 ? AF_INET : AF_INET6;
		for (int send = 0; send <= 1; send++) {
			for (unsigned i = 0; i < sizeof families / sizeof *families; i++) {
				if (send && families[i] < 0) continue;
				printf("%s %s zero family%d", names[k], send ? "send" : "connect", families[i]);
				for (unsigned j = 0; j < sizeof sizes / sizeof *sizes; j++)
					attempt(k, fresh, k, families[i], sizes[j], 1, send);
				putchar('\n');
			}
			for (int state = fresh; state <= joined; state++) {
				for (int dest = k == v4 ? v4 : v6; dest <= (k == v4 ? v4 : mapped); dest++) {
					int n = dest == v4 ? 16 : 28;
					printf("%s state%d %s %s", names[k], state, send ? "send" : "connect", names[dest]);
					attempt(k, state, dest, family, n, 0, send);
					attempt(k, state, dest, family, n, 1, send);
					attempt(k, state, dest, 0, n, 0, send);
					attempt(k, state, dest, AF_UNIX, n, 0, send);
					attempt(k, state, dest, family, n-1, 0, send);
					attempt(k, state, dest, family, n+1, 0, send);
					attempt(k, state, dest, family, 1, 0, send);
					if (!send) attempt(k, state, dest, -1, n, 0, 0);
					putchar('\n');
				}
			}
		}
	}
	close(servers[0]);
	close(servers[1]);
	return 0;
}
