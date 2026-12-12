// Local datagrams preserve record boundaries. Compare the flags supplied by
// the sender with what recvmsg reports to a peeking and a consuming reader.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

enum { nbio = 0x20000, skipFilter = 0x40000 };

static int result(ssize_t n) { return n < 0 ? -errno : (int)n; }

static void receive(int fd, int flags, size_t room) {
	char buf[8] = {0};
	struct iovec iov = {buf, room};
	struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
	int n = result(recvmsg(fd, &msg, flags));
	printf(" %d/%x/%d", n, msg.msg_flags, buf[0]);
}

static void check(unsigned flag) {
	int f[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, f)) exit(1);
	int n = result(send(f[0], "abc", 3, flag));
	printf("flag %x sent %d, received", flag, n);
	receive(f[1], MSG_DONTWAIT | MSG_PEEK, 8);
	receive(f[1], MSG_DONTWAIT, 8);
	if (send(f[0], "xyz", 3, 0) != 3) exit(2);
	receive(f[1], flag | MSG_DONTWAIT, 8);
	receive(f[1], MSG_DONTWAIT, 8);
	struct iovec iov = {"msg", 3};
	struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
	printf(" sendmsg %d", result(sendmsg(f[0], &msg, flag)));
	receive(f[1], MSG_DONTWAIT, 8);
	putchar('\n');
	close(f[0]);
	close(f[1]);
}

static void record(int size, int room) {
	int f[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, f)) exit(3);
	printf("record %d into %d sent %d", size, room, result(send(f[0], "abc", size, MSG_EOR)));
	receive(f[1], MSG_DONTWAIT | MSG_PEEK, room);
	receive(f[1], MSG_DONTWAIT, room);
	receive(f[1], MSG_DONTWAIT, 8);
	putchar('\n');
	close(f[0]);
	close(f[1]);
}

static void named(const char *dir, int len) {
	int f[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, f)) exit(4);
	uint8_t from[255] = {len, AF_UNIX}, got[255] = {0};
	char *path = (char *)from + 2;
	if (snprintf(path, 253, "%s/s", dir) >= 253) exit(5);
	int bound = result(bind(f[0], (struct sockaddr *)from, len));
	int sent = result(send(f[0], "a", 1, 0));
	socklen_t n = sizeof got;
	char c;
	int r = result(recvfrom(f[1], &c, 1, MSG_DONTWAIT, (struct sockaddr *)got, &n));
	printf("address %d bind %d send %d recv %d length %u same %d\n",
	    len, bound, sent, r, n, n == len && !memcmp(got, from, len));
	close(f[0]);
	close(f[1]);
	if (!bound && unlink(path)) exit(6);
}

int main(void) {
	for (uint32_t bit = 1; bit; bit <<= 1) check(bit);
	check(skipFilter | MSG_OOB);
	record(3, 2);
	record(3, 0);
	record(0, 8);
	record(0, 0);
	int f[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, f)) return 7;
	printf("empty nbio");
	receive(f[1], nbio, 1);
	putchar('\n');
	close(f[0]);
	close(f[1]);
	char dir[104];
	const char *tmp = getenv("TMPDIR");
	if (snprintf(dir, sizeof dir, "%s/dgf.XXXXXX", tmp ? tmp : "/tmp") >= sizeof dir || !mkdtemp(dir)) return 8;
	named(dir, 224);
	named(dir, 225);
	named(dir, 255);
	return rmdir(dir);
}
