// Address validation and sbreserve limits on local sockets.
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

static int result(int r) { return r < 0 ? errno : 0; }

static int get(int fd, int opt) {
	int value;
	socklen_t len = sizeof value;
	if (getsockopt(fd, SOL_SOCKET, opt, &value, &len) || len != sizeof value) exit(1);
	return value;
}

static void addresses(int kind) {
	int fd = socket(AF_UNIX, kind, 0);
	if (fd < 0) exit(1);
	unsigned char bytes[256] = {0, AF_UNIX, 0, 'a'};
	struct sockaddr *sa = (void *)bytes;
	int lengths[] = {0, 1, 2, 3, 106, 128, 129, 255, 256};
	for (int i = 0; i < sizeof lengths / sizeof *lengths; i++) {
		int n = lengths[i];
		int b = result(bind(fd, sa, n)), c = result(connect(fd, sa, n));
		int bn = result(bind(fd, NULL, n)), cn = result(connect(fd, NULL, n));
		printf("%d length %d bind %d connect %d null %d/%d\n", kind, n, b, c, bn, cn);
	}
	bytes[1] = AF_INET;
	printf("wrong family %d/%d\n", result(bind(fd, sa, 2)), result(connect(fd, sa, 2)));
	close(fd);
}

static void sizes(int fd, int opt) {
	const int maximum = 8 << 20;
	int values[] = {-1, 0, 1, maximum-1, maximum+1, INT_MAX, maximum, maximum+1, 512};
	printf("option %x", opt);
	for (int i = 0; i < sizeof values / sizeof *values; i++) {
		int r = result(setsockopt(fd, SOL_SOCKET, opt, &values[i], sizeof(int)));
		printf(" %d/%d", r, get(fd, opt));
	}
	puts("");
}

static void lengths(int fd, int opt) {
	int v[2] = {100, 0};
	printf("lengths %x", opt);
	for (int i = 0; i <= 8; i++)
		printf(" %d", result(setsockopt(fd, SOL_SOCKET, opt, v, i)));
	printf(" null %d/%d/%d value %d\n", result(setsockopt(fd, SOL_SOCKET, opt, NULL, 0)),
	       result(setsockopt(fd, SOL_SOCKET, opt, NULL, 1)), result(setsockopt(fd, SOL_SOCKET, opt, NULL, 4)), get(fd, opt));
}

int main(void) {
	for (int kind = SOCK_STREAM; kind <= SOCK_DGRAM; kind++) {
		addresses(kind);
		int pair[2];
		if (socketpair(AF_UNIX, kind, 0, pair)) return 2;
		int fd = pair[0];
		sizes(fd, SO_RCVBUF);
		lengths(fd, SO_RCVBUF);
		lengths(fd, SO_SNDLOWAT);
		lengths(fd, SO_NOSIGPIPE);
		if (kind == SOCK_STREAM) {
			sizes(fd, SO_SNDBUF);
			printf("send low after shrink %d\n", get(fd, SO_SNDLOWAT));
			lengths(fd, SO_SNDBUF);
			lengths(fd, 0x1100); // SO_DEFUNCTOK
			int zero = 0;
			int r = result(setsockopt(fd, SOL_SOCKET, 0x1100, &zero, 4));
			printf("clear defunct %d value %d\n", r, get(fd, 0x1100));
			int high = INT_MAX;
			if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &high, 4) || write(fd, "12345", 5) != 5) return 3;
			for (int i = 0; i < 3; i++) {
				char data[5];
				if (i == 2 && read(pair[1], data, sizeof data) != 5) return 4;
				r = result(setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &high, 4));
				printf("resize %d error %d send %d\n", i, r, get(fd, SO_SNDBUF));
			}
		}
		close(pair[0]);
		close(pair[1]);
	}
	return 0;
}
