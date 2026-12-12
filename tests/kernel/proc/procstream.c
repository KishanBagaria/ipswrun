// AF_UNIX stream backpressure is reflected in the sender's high water
// marks. The receiver retains each mbuf until its last byte is consumed.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

extern int __proc_info(int, int, int, uint64_t, void *, int);

static int pair[2];
static char bytes[65536];

static void start(void) {
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) exit(1);
}

static void finish(void) {
	close(pair[0]);
	close(pair[1]);
}

static void report(const char *label) {
	uint32_t info[792 / 4];
	printf("%s", label);
	for (int i = 0; i < 2; i++) {
		if (__proc_info(3, getpid(), 3, pair[i], info, sizeof info) != sizeof info) exit(2);
		const uint32_t *b = info + (i ? 208 : 232) / 4;
		printf(" %s %u/%u mem%u/%u low%u flags%x", i ? "rcv" : "snd",
		    b[0], b[1], b[2], b[3], b[4], b[5]);
	}
	putchar('\n');
}

static void put(int n) {
	if (write(pair[0], bytes, n) != n) exit(3);
}

static void take(int n) {
	if (read(pair[1], bytes, n) != n) exit(4);
}

static void rights(int n) {
	int c[] = {CMSG_LEN(sizeof(int)), SOL_SOCKET, SCM_RIGHTS, STDERR_FILENO};
	struct iovec iov = {bytes, n};
	struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
	if (sendmsg(pair[0], &msg, 0) != n) exit(5);
}

int main(void) {
	start();
	report("empty");
	int lengths[] = {1, 288, 289, 575, 576, 577, 2048, 2049, 4096, 4097, 4384, 4385, 4672, 4673, 8192};
	for (unsigned i = 0; i < sizeof lengths / sizeof *lengths; i++) {
		int n = lengths[i];
		put(n);
		report("queued");
		if (n > 1) {
			take(n - 1);
			report("last");
		}
		take(1);
	}
	put(200); put(88); report("inline full");
	take(100); put(1); report("partial and append");
	take(188); report("cross");
	take(1);
	put(600); put(512); report("small append");
	put(513); report("large append");
	take(1625);
	rights(0); report("control only");
	put(3); report("followed");
	take(1); report("control consumed");
	rights(100); report("two records");
	take(2); report("one record");
	take(100); report("drained");
	put(300);
	int size = 2048;
	if (setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof size)) exit(6);
	report("resized");
	take(288); report("partial after resize");
	take(12); report("empty after resize");
	finish();
	start();
	put(200); put(100); report("past tail");
	take(200); report("past partial");
	if (shutdown(pair[1], SHUT_RD)) exit(7);
	report("shutdown");
	put(1); report("post shutdown");
	finish();
	start();
	size = sizeof bytes;
	if (setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof size)) exit(8);
	put(8193); report("8193"); take(8193);
	put(65536); report("65536"); take(65536);
	put(1); put(600); report("no merge"); take(1); report("large remains");
	close(pair[1]);
	uint32_t info[792 / 4];
	if (__proc_info(3, getpid(), 3, pair[0], info, sizeof info) != sizeof info) return 9;
	printf("closed sender %u/%u\n", info[236/4], info[244/4]);
	close(pair[0]);
	return 0;
}
