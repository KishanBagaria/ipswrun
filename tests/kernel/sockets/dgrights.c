// SCM_RIGHTS on local datagrams. Check the transferred pipe, not just
// descriptor numbers, and observe the queue after externalization fails.
#include "../proc/socketinfo.h"
#include <sys/ioctl.h>
#include <sys/event.h>
#include <sys/syscall.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include <sys/resource.h>

static int pair[2], source[2];

static void report(void) {
	struct buffer b = get(3, pair[1]).receive;
	int bytes = -1, first = -1;
	socklen_t n = sizeof first;
	if (ioctl(pair[1], FIONREAD, &bytes) ||
	    getsockopt(pair[1], SOL_SOCKET, SO_NREAD, &first, &n)) exit(1);
	printf("queue %u memory %u readable %d first %d\n", b.count, b.memory, bytes, first);
}

static void sendfds(int count, int len, int fd) {
	int control[259] = {CMSG_LEN(4 * count), SOL_SOCKET, SCM_RIGHTS};
	for (int i = 0; i < count; i++) control[i+3] = fd;
	char data[2048] = "text";
	struct iovec part = {data, len};
	struct msghdr msg = {.msg_iov = &part, .msg_iovlen = 1,
	    .msg_control = control, .msg_controllen = CMSG_SPACE(4 * count)};
	ssize_t n = sendmsg(pair[0], &msg, MSG_DONTWAIT);
	printf("send %d/%d = %zd\n", count, len, n < 0 ? -errno : n);
}

static void receive(int size, int flags, int room) {
	int control[259] = {0};
	char data[2048] = {0};
	struct sockaddr_un addr;
	struct iovec part = {data, size};
	struct msghdr msg = {.msg_name = &addr, .msg_namelen = sizeof addr, .msg_iov = &part,
	    .msg_iovlen = 1, .msg_control = control, .msg_controllen = room};
	ssize_t n = recvmsg(pair[1], &msg, flags | MSG_DONTWAIT);
	if (n < 0) {
		printf("receive error %d\n", errno);
		return;
	}
	printf("receive %zd first %d flags %x name %d control %d", n, data[0],
	    msg.msg_flags, msg.msg_namelen, msg.msg_controllen);
	if (msg.msg_controllen >= 12) {
		printf(" header %d/%x/%d", control[0], control[1], control[2]);
		for (unsigned i = 3; i < msg.msg_controllen / 4; i++) {
			int fd = control[i];
			if (flags & MSG_PEEK) {
				if (fd) exit(2);
			} else {
				char c;
				if (fd < 3 || write(fd, "x", 1) != 1 || read(source[0], &c, 1) != 1 ||
				    c != 'x' || close(fd)) exit(3);
			}
		}
	}
	putchar('\n');
}

static void release(int flush) {
	if (pipe(source) || socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) exit(11);
	if (fcntl(source[0], F_SETFL, O_NONBLOCK)) exit(12);
	sendfds(1, 1, source[1]);
	close(source[1]);
	char c;
	ssize_t r = read(source[0], &c, 1);
	printf("held %zd ", r < 0 ? -errno : r);
	if (flush ? shutdown(pair[1], SHUT_RD) : close(pair[1])) exit(13);
	printf("released %zd\n", read(source[0], &c, 1));
	if (flush) close(pair[1]);
	close(pair[0]);
	close(source[0]);
}

int main(void) {
	release(0);
	release(1);
	if (pipe(source) || socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return 4;
	if (fcntl(pair[0], F_SETFL, O_NONBLOCK)) return 9;
	int counts[] = {0, 1, 2, 34, 35};
	for (unsigned i = 0; i < sizeof counts / sizeof *counts; i++) {
		sendfds(counts[i], i, source[1]);
		report();
		receive(2, MSG_PEEK, 16);
		receive(2, 0, 1036);
		report();
	}
	sendfds(1, 0, source[1]);
	receive(0, 0, 16);
	sendfds(1, 2048, source[1]);
	report();
	receive(2048, 0, 16);
	sendfds(1, 1, -1);
	int kq = kqueue();
	if (kq < 0) return 14;
	sendfds(1, 1, kq);
	close(kq);
	int client = syscall(501, 0); // necp_open
	if (client < 0) return 15;
	sendfds(1, 1, client);
	close(client);
	int control[4] = {0};
	char c;
	struct iovec iov = {&c, 1};
	struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1,
	    .msg_control = control, .msg_controllen = sizeof control};
	if (recvmsg(pair[1], &msg, MSG_DONTWAIT) != 1 || msg.msg_controllen != sizeof control) return 16;
	char id[16] = {1}, buf[512];
	int rc = syscall(502, control[3], 8, id, sizeof id, buf, sizeof buf);
	printf("transferred NECP client %d\n", rc < 0 ? -errno : rc);
	close(control[3]);
	sendfds(255, 1, source[1]);
	int room = 32;
	if (setsockopt(pair[1], SOL_SOCKET, SO_RCVBUF, &room, sizeof room)) return 5;
	sendfds(1, 1, source[1]);
	sendfds(1, 0, source[1]);
	report();
	receive(1, 0, 16);
	room = 4096;
	if (setsockopt(pair[1], SOL_SOCKET, SO_RCVBUF, &room, sizeof room)) return 6;
	sendfds(1, 4, source[1]);
	int available = dup(source[0]);
	if (available < 0 || close(available)) return 10;
	ssize_t bad = recv(pair[1], (void *)1, 4, MSG_DONTWAIT);
	if (bad < 0) bad = -errno;
	printf("bad output %zd installed %d\n", bad, fcntl(available, F_GETFD) >= 0);
	report();
	receive(4, 0, 16);
	close(available);
	sendfds(2, 4, source[1]);
	struct rlimit lim;
	if (getrlimit(RLIMIT_NOFILE, &lim)) return 7;
	lim.rlim_cur = 3;
	if (setrlimit(RLIMIT_NOFILE, &lim)) return 8;
	receive(4, 0, 20);
	report();
	receive(4, 0, 20);
	report();
	close(pair[1]);
	close(pair[0]);
	close(source[1]);
	close(source[0]);
	return 0;
}
