// Compare the charge for a packet-header mbuf with the charge for
// SCM_RIGHTS in a plain mbuf. A fresh pair prevents stream coalescing.
#include "../proc/socketinfo.h"

static void measure(int kind, int len, int count, int file) {
	int pair[2];
	if (socketpair(AF_UNIX, kind, 0, pair)) exit(1);
	int control[3 + 35] = {CMSG_LEN(4 * count), SOL_SOCKET, SCM_RIGHTS};
	for (int i = 0; i < count; i++) control[3+i] = file;
	char bytes[2048] = {0};
	struct iovec part = {bytes, len};
	struct msghdr msg = {.msg_iov = &part, .msg_iovlen = 1};
	if (count) {
		msg.msg_control = control;
		msg.msg_controllen = CMSG_SPACE(4 * count);
	}
	if (sendmsg(pair[0], &msg, MSG_DONTWAIT) != len) exit(2);
	struct buffer b = get(3, pair[1]).receive;
	printf("%s bytes %d files %d queued %u memory %u\n",
	       kind == SOCK_STREAM ? "stream" : "datagram", len, count, b.count, b.memory);
	if (close(pair[1]) || close(pair[0])) exit(3);
}

int main(void) {
	int sizes[] = {1, 79, 80, 81, 223, 224, 225, 287, 288, 289, 2048};
	int counts[] = {1, 26, 27, 34, 35};
	int file = open("/dev/null", O_RDONLY);
	if (file < 0) return 4;
	for (int i = 0; i < 2; i++) {
		int kind = i ? SOCK_STREAM : SOCK_DGRAM;
		for (unsigned j = 0; j < sizeof sizes / sizeof *sizes; j++)
			measure(kind, sizes[j], 0, file);
		for (unsigned j = 0; j < sizeof counts / sizeof *counts; j++)
			measure(kind, 1, counts[j], file);
		measure(kind, 81, 27, file);
	}
	return close(file);
}
