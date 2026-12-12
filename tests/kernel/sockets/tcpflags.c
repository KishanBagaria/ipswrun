// TCP message flags and ancillary data on loopback. Use a short timeout
// to distinguish the two phases of a partial MSG_WAITALL receive.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

enum { waitstream = 0x200, nbio = 0x20000, skipfilter = 0x40000 };
static int result(int n) { return n < 0 ? -errno : n; }

static int loop(int *sender, int *receiver) {
	int l = socket(AF_INET, SOCK_STREAM, 0);
	*sender = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t n = sizeof a;
	if (bind(l, (void *)&a, n) || getsockname(l, (void *)&a, &n) || listen(l, 1) ||
	    connect(*sender, (void *)&a, n) || (*receiver = accept(l, NULL, NULL)) < 0)
		return -1;
	close(l);
	return 0;
}

static int receive(int fd, int flags, int room) {
	char b[12] = {0}, control[64] = {0};
	struct iovec part = {b, room};
	struct msghdr h = {.msg_iov = &part, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control};
	int r = result(recvmsg(fd, &h, flags));
	printf(" got %d flags %#x control %u data '%s'", r, h.msg_flags, h.msg_controllen, b);
	return r;
}

static void ancillary(int s, int t, int room, int size, int level, int type) {
	union { struct cmsghdr hdr; char bytes[1032]; } c = {.hdr = {size, level, type}};
	int bad = -1;
	memcpy(CMSG_DATA(&c.hdr), &bad, sizeof bad);
	struct iovec parts[] = {{"a", 1}, {"b", 1}};
	struct msghdr h = {.msg_iov = parts, .msg_iovlen = 2, .msg_control = &c, .msg_controllen = room};
	if (room < 0) h.msg_control = (void *)1, h.msg_controllen = 16;
	int sent = result(sendmsg(s, &h, 0));
	printf("ancillary %d/%d %d/%d send %d", room, size, level, type, sent);
	if (sent > 0) receive(t, MSG_WAITALL, 2);
	puts("");
}

static void partial(int s, int t, int flags, int nonblock) {
	char buffer[8] = {0};
	if (send(s, "ab", 2, 0) != 2 || recv(t, buffer, 2, MSG_PEEK|MSG_WAITALL) != 2) return;
	fcntl(t, F_SETFL, nonblock ? O_NONBLOCK : 0);
	printf("partial %#x nonblock %d", flags, nonblock);
	receive(t, flags, 5);
	printf(" left %d\n", result(recv(t, buffer, sizeof buffer, MSG_DONTWAIT)));
	fcntl(t, F_SETFL, 0);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	int s = socket(AF_INET, SOCK_STREAM, 0), t;
	char b[8];
	printf("fresh eor %d skip %d send oob %d recv oob %d\n", result(send(s, "x", 1, MSG_EOR)),
	       result(send(s, "x", 1, skipfilter)), result(send(s, "x", 1, MSG_OOB)), result(recv(s, b, 1, MSG_OOB)));
	close(s);
	if (loop(&s, &t)) return 1;
	struct timeval timeout = {.tv_usec = 40000};
	if (setsockopt(t, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout)) return 1;
	int flags[] = {0, MSG_PEEK, MSG_DONTROUTE, MSG_EOR, MSG_TRUNC, MSG_CTRUNC, MSG_WAITALL,
	               MSG_DONTWAIT, 0x100, waitstream, 0x400, 0x800, 0x1000, 0x2000, 0x4000,
	               0x8000, 0x10000, nbio, skipfilter, 0x80000, 0x100000, 0x40000000};
	for (unsigned i = 0; i < sizeof flags / sizeof *flags; i++) {
		int n = result(send(s, "A", 1, flags[i]));
		printf("flag %#x send %d", flags[i], n);
		if (n <= 0 && send(s, "B", 1, 0) != 1) return 1;
		if (recv(t, b, 1, MSG_PEEK) != 1) return 1;
		receive(t, flags[i], 1);
		printf(" left %d\n", result(recv(t, b, 1, MSG_DONTWAIT)));
	}
	printf("no urgent %d\n", result(recv(t, b, 1, MSG_OOB|MSG_DONTWAIT)));
	partial(s, t, MSG_WAITALL, 0);
	partial(s, t, MSG_WAITALL, 1);
	partial(s, t, MSG_WAITALL|MSG_DONTWAIT, 0);
	partial(s, t, MSG_WAITALL|MSG_PEEK, 0);
	partial(s, t, MSG_WAITALL|MSG_PEEK|MSG_DONTWAIT, 0);
	partial(s, t, MSG_WAITALL|nbio, 0);
	partial(s, t, waitstream, 0);
	partial(s, t, waitstream, 1);
	partial(s, t, waitstream|MSG_DONTWAIT, 0);
	partial(s, t, waitstream|MSG_PEEK, 0);
	int rooms[] = {-1, 0, 11, 12, 13, 16, 1030, 1031};
	for (unsigned i = 0; i < sizeof rooms / sizeof *rooms; i++)
		ancillary(s, t, rooms[i], rooms[i], SOL_SOCKET, SCM_RIGHTS);
	ancillary(s, t, 16, 0, SOL_SOCKET, SCM_RIGHTS);
	ancillary(s, t, 16, 11, SOL_SOCKET, SCM_RIGHTS);
	ancillary(s, t, 16, 17, SOL_SOCKET, SCM_RIGHTS);
	ancillary(s, t, 16, 16, SOL_SOCKET, 8);
	ancillary(s, t, 32, 29, SOL_SOCKET, 8);
	ancillary(s, t, 32, 32, SOL_SOCKET, 8);
	ancillary(s, t, 16, 16, 99, 99);
	int one = 1;
	printf("stamp %d tos %d", result(setsockopt(t, SOL_SOCKET, SO_TIMESTAMP, &one, sizeof one)),
	       result(setsockopt(t, IPPROTO_IP, IP_RECVTOS, &one, sizeof one)));
	send(s, "x", 1, 0);
	receive(t, 0, 1);
	puts("");
	struct linger linger = {1, 0};
	setsockopt(s, SOL_SOCKET, SO_LINGER, &linger, sizeof linger);
	close(s);
	struct pollfd f = {t, POLLIN, 0};
	poll(&f, 1, 1000);
	printf("reset");
	receive(t, MSG_PEEK, 0);
	receive(t, 0, 0);
	receive(t, 0, 1);
	puts("");
	close(t);
	return 0;
}
