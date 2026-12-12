// sendit copies a destination on connected streams. recvit copies only a
// zero address length, and only if both output pointers were supplied.
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int result(ssize_t value) { return value < 0 ? -errno : (int)value; }

static void connected(int tx, int rx, socklen_t *readonly, int tcp) {
	struct sockaddr_storage space[2] = {0};
	struct sockaddr *addr = (void *)space;
	addr->sa_family = AF_UNIX;
	socklen_t sizes[] = {0, 1, 2, 16, 128, 129, 255, 256};
	printf("destination");
	for (unsigned i = 0; i < sizeof sizes/sizeof *sizes; ++i) {
		int n = result(sendto(tx, "a", 1, 0, addr, sizes[i]));
		printf(" %u=%d", sizes[i], n);
		char c;
		if (n == 1 && (read(rx, &c, 1) != 1 || c != 'a')) exit(1);
	}
	printf(" bad=%d\n", result(sendto(tx, "a", 1, 0, (void *)1, 16)));
	socklen_t len = 64;
	char c = '-';
	int n = result(recvfrom(rx, &c, 1, MSG_DONTWAIT, addr, &len));
	printf("empty %d len%u\n", n, len);
	if (sendto(tx, "abcd", 4, 0, NULL, 256) != 4) exit(2);
	memset(space, 0x5a, sizeof space);
	n = result(recvfrom(rx, &c, 1, MSG_PEEK, addr, &len));
	printf("peek %d %c len%u untouched%d\n", n, c, len, addr->sa_len == 0x5a);
	len = 64;
	n = result(recvfrom(rx, &c, 1, 0, NULL, &len));
	printf("null address %d %c len%u\n", n, c, len);
	n = result(recvfrom(rx, &c, 1, 0, addr, NULL));
	printf("null length %d %c untouched%d\n", n, c, addr->sa_len == 0x5a);
	n = result(recvfrom(rx, &c, 1, 0, addr, (void *)1));
	printf("bad length %d %c\n", n, c);
	n = result(recvfrom(rx, &c, 1, 0, NULL, (void *)1));
	printf("bad length alone %d %c\n", n, c);
	n = result(recvfrom(rx, &c, 1, 0, addr, readonly));
	printf("readonly %d %c len%u\n", n, c, *readonly);
	n = result(recvfrom(rx, &c, 1, 0, (void *)1, &len));
	printf("bad address %d %c len%u\n", n, c, len);
	if (tcp) {
		struct timeval tv = {.tv_usec = 50000};
		if (setsockopt(rx, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) || write(tx, "e", 1) != 1) exit(9);
		char b[2] = {0};
		n = result(recvfrom(rx, b, 2, 0x200 /* MSG_WAITSTREAM */, addr, readonly));
		printf("partial timeout %d %c len%u\n", n, b[0], *readonly);
	}
	if (shutdown(tx, SHUT_WR)) exit(3);
	len = 64;
	n = result(recvfrom(rx, &c, 1, 0, addr, &len));
	printf("eof %d len%u\n", n, len);
	close(tx);
	close(rx);
}

int main(void) {
	socklen_t *readonly = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (readonly == MAP_FAILED) return 4;
	*readonly = 64;
	if (mprotect(readonly, 16384, PROT_READ)) return 5;
	int pair[2];
	char c;
	printf("invalid fd %d\n", result(recvfrom(-1, &c, 1, 0, NULL, (void *)1)));
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 6;
	puts("local");
	connected(pair[0], pair[1], readonly, 0);
	for (int six = 0; six < 2; six++) {
		int af = six ? AF_INET6 : AF_INET;
		int listener = socket(af, SOCK_STREAM, 0), client = socket(af, SOCK_STREAM, 0);
		struct sockaddr_in a4 = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
		struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
		struct sockaddr *a = six ? (void *)&a6 : (void *)&a4;
		socklen_t len = six ? sizeof a6 : sizeof a4;
		if (bind(listener, a, len) || getsockname(listener, a, &len) || listen(listener, 1) || connect(client, a, len)) return 7;
		int server = accept(listener, NULL, NULL);
		if (server < 0) return 8;
		close(listener);
		puts(six ? "tcp6" : "tcp4");
		connected(client, server, readonly, 1);
	}
	munmap(readonly, 16384);
	return 0;
}
