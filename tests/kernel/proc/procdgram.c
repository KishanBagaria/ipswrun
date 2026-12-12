// AF_UNIX datagrams consume a sender address and one packet buffer each.
// Check the cluster threshold and which budget runs out first.
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

extern int __proc_info(int, int, int, uint64_t, void *, int);

static int pair[2];
static char data[2048];

static void report(const char *label) {
	uint32_t info[792 / 4];
	if (__proc_info(3, getpid(), 3, pair[1], info, sizeof info) != sizeof info) exit(2);
	const uint32_t *rcv = info + 208 / 4;
	struct pollfd p = {.fd = pair[0], .events = POLLOUT};
	if (poll(&p, 1, 0) < 0) exit(3);
	printf("%s bytes %u/%u memory %u/%u writable %d\n", label,
	    rcv[0], rcv[1], rcv[2], rcv[3], !!(p.revents & POLLOUT));
}

static void fill(int room, int size) {
	if (setsockopt(pair[1], SOL_SOCKET, SO_RCVBUF, &room, sizeof room)) exit(4);
	int count = 0;
	while (count < 100 && send(pair[0], data, size, 0) == size) count++;
	printf("%d messages of %d stopped with %d\n", count, size, errno);
	if (!count || count == 100) exit(5);
	report("full");
	if (recv(pair[1], data, sizeof data, 0) != size) exit(6);
	report("one removed");
	for (int i = 1; i < count; i++)
		if (recv(pair[1], data, sizeof data, 0) != size) exit(7);
}

int main(void) {
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return 1;
	int lengths[] = {0, 1, 288, 289, 2048};
	for (unsigned i = 0; i < sizeof lengths / sizeof *lengths; i++) {
		if (send(pair[0], data, lengths[i], 0) != lengths[i]) return 8;
		report("queued");
	}
	if (recv(pair[1], data, sizeof data, MSG_PEEK) != 0) return 9;
	report("peek");
	for (int i = 0; i < 5; i++)
		if (recv(pair[1], data, 1, 0) != (i != 0)) return 10;
	report("drained");
	fill(4096, 1);
	fill(4096, 289);
	fill(256, 100);
	fill(130, 0);
	int room = 8 << 20;
	if (setsockopt(pair[1], SOL_SOCKET, SO_RCVBUF, &room, sizeof room)) return 11;
	report("large");
	close(pair[1]);
	close(pair[0]);
	return 0;
}
