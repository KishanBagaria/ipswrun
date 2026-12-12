// Compare the families a listener actually accepts after bind or a failed
// connect. All clients connect to loopback ports held by this process.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

static int result(int r) { return r < 0 ? -errno : r; }

static int open_tcp(int six) {
	int s = socket(six ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
	if (s < 0) exit(2);
	return s;
}

static int address(int fd, int six, int mapped, int plain, int bind_it, uint16_t port) {
	struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_port = port,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	struct sockaddr_in6 b = {.sin6_len = sizeof b, .sin6_family = plain ? 0 : AF_INET6, .sin6_port = port,
		.sin6_addr = in6addr_loopback};
	if (mapped) inet_pton(AF_INET6, "::ffff:127.0.0.1", &b.sin6_addr);
	struct sockaddr *dst = six ? (void *)&b : (void *)&a;
	return result(bind_it ? bind(fd, dst, dst->sa_len) : connect(fd, dst, dst->sa_len));
}

static uint16_t port_of(int fd) {
	struct sockaddr_storage a = {0};
	socklen_t n = sizeof a;
	if (getsockname(fd, (void *)&a, &n)) exit(3);
	return a.ss_family == AF_INET6 ? ((struct sockaddr_in6 *)&a)->sin6_port : ((struct sockaddr_in *)&a)->sin_port;
}

static void families(int mode) {
	int l = open_tcp(1);
	int r = address(l, 1, mode <= 1, mode == 2, mode == 0, 0);
	uint16_t port = port_of(l);
	printf("mode %d setup %d port %d", mode, r, !!port);
	printf(" listen %d", result(listen(l, 1)));
	printf(" repeat %d", result(listen(l, 2)));
	if (!port) exit(4);
	for (int six = 0; six < 2; six++) {
		int s = open_tcp(six);
		int c = address(s, six, 0, 0, 0, port);
		printf(" v%d %d", six ? 6 : 4, c);
		if (!c) {
			struct sockaddr_in6 a = {0};
			socklen_t n = sizeof a;
			int t = accept(l, (void *)&a, &n);
			printf(" accept %d mapped %d", result(t < 0 ? -1 : 0), IN6_IS_ADDR_V4MAPPED(&a.sin6_addr) != 0);
			if (t >= 0) close(t);
		}
		close(s);
	}
	puts("");
	close(l);
}

static void low(int six, int client) {
	int s = open_tcp(six), low = 2;
	if (setsockopt(s, six ? IPPROTO_IPV6 : IPPROTO_IP, six ? IPV6_PORTRANGE : IP_PORTRANGE, &low, sizeof low)) exit(5);
	int l = open_tcp(six);
	if (address(l, six, 0, 0, 1, 0) || listen(l, 1)) exit(6);
	int r = client ? address(s, six, 0, 0, 0, client == 1 ? port_of(l) : 0) : result(listen(s, 1));
	printf("low v%d %s %d port %d\n", six ? 6 : 4, client == 2 ? "port-zero" : client ? "connect" : "listen", r, !!port_of(s));
	close(s); close(l);
}

static void connected(int how) {
	int l = open_tcp(0), s = open_tcp(0);
	if (address(l, 0, 0, 0, 1, 0) || listen(l, 1) || address(s, 0, 0, 0, 0, port_of(l))) exit(7);
	int t = accept(l, NULL, NULL);
	if (t < 0) exit(8);
	close(l);
	printf("live %d client %d", how, result(listen(s, 1)));
	printf(" server %d", result(listen(t, 1)));
	if (how == 3) {
		if (shutdown(s, SHUT_WR)) exit(9);
		usleep(50000);
		if (shutdown(s, SHUT_RD)) exit(9);
	} else if (how == 4) {
		if (shutdown(s, SHUT_RD) || shutdown(s, SHUT_WR)) exit(9);
	} else if (shutdown(s, how == 5 ? SHUT_WR : how)) exit(9);
	if (how != SHUT_RD) {
		char b;
		if (recv(t, &b, 1, 0) != 0) exit(10);
		usleep(50000);
	}
	if (how == 5) {
		if (shutdown(t, SHUT_WR)) exit(11);
		usleep(50000);
	}
	int r = result(listen(s, 1));
	printf(" after %d", r);
	printf(" peer %d\n", result(listen(t, 1)));
	if (r == 0) {
		struct pollfd p = {s, POLLIN|POLLOUT, 0};
		if (poll(&p, 1, 0) < 0 || fcntl(s, F_SETFL, O_NONBLOCK)) exit(12);
		printf("poll %d repeat %d", p.revents, result(listen(s, 1)));
		printf(" accept %d", result(accept(s, NULL, NULL)));
		int c = open_tcp(0);
		printf(" reconnect %d\n", address(c, 0, 0, 0, 0, port_of(s)));
		close(c);
	}
	close(s); close(t);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	for (int mode = 0; mode < 4; mode++) families(mode);
	for (int six = 0; six < 2; six++) for (int c = 0; c < 3; c++) low(six, c);
	for (int how = SHUT_RD; how <= 5; how++) connected(how);
	return 0;
}
