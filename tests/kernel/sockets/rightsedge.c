// Exercise control records independently of stream data. Avoid printing fd
// numbers, which depend on the descriptors inherited from the test runner.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

extern int proc_pidinfo(int, int, uint64_t, void *, int);
static int pair[2], source;

static void start(void) {
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) exit(1);
}

static void finish(void) {
	close(pair[0]);
	close(pair[1]);
}

static void sendfds(int count, const char *text) {
	int control[5] = {CMSG_LEN(4 * count), SOL_SOCKET, SCM_RIGHTS, source, source};
	struct iovec iov = {(void *)text, strlen(text)};
	struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control,
	    .msg_controllen = CMSG_SPACE(count * 4)};
	ssize_t n = sendmsg(pair[0], &msg, 0);
	if (n < 0) { printf("send error %d\n", errno); return; }
	struct pollfd p = {.fd = pair[1], .events = POLLIN};
	int ready = poll(&p, 1, 0);
	printf("send %d/%zu = %zd ready %d\n", count, strlen(text), n, ready);
}

static void receive(int size, int flags) {
	int control[5] = {-1,-1,-1,-1,-1};
	char buf[32] = {0};
	struct iovec iov = {buf, size};
	struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control,
	    .msg_controllen = sizeof control};
	ssize_t n = recvmsg(pair[1], &msg, flags);
	if (n < 0) {
		printf("receive error %d\n", errno);
		return;
	}
	printf("receive %zd '%s' flags %x control %u", n, buf, msg.msg_flags, msg.msg_controllen);
	if (msg.msg_controllen >= 12) {
		printf(" header %d/%x/%d", control[0], control[1], control[2]);
		for (int i = 3; i < msg.msg_controllen / 4; i++) {
			int fd = control[i];
			if (flags & MSG_PEEK) printf(" zero %d", fd == 0);
			else printf(" valid %d", fd > 2 && fd != source && close(fd) == 0);
		}
	}
	putchar('\n');
}

static void addresses(void) {
	int flags[33] = {0};
	for (int i = 0; i < 32; i++) flags[i+1] = 1u << i;
	for (unsigned i = 0; i < sizeof flags / sizeof *flags; i++) {
		start();
		ssize_t n = send(pair[0], "x", 1, flags[i]);
		printf("send %x = %zd", flags[i], n < 0 ? -errno : n);
		struct iovec part = {"y", 1};
		struct msghdr msg = {.msg_iov = &part, .msg_iovlen = 1};
		ssize_t sent = sendmsg(pair[0], &msg, flags[i]);
		printf(" sendmsg %zd\n", sent < 0 ? -errno : sent);
		if (n == 1 && i == 0) {
			struct sockaddr sa = {.sa_len = 77};
			socklen_t len = sizeof sa;
			char c;
			n = recvfrom(pair[1], &c, 1, MSG_PEEK, &sa, &len);
			printf("peek %zd size %u untouched %d\n", n, len, sa.sa_len == 77);
			n = recvfrom(pair[1], &c, 1, 0, &sa, NULL);
			printf("null length %zd\n", n < 0 ? -errno : n);
		}
		finish();
		start();
		if (write(pair[0], "z", 1) != 1) exit(14);
		receive(1, flags[i]);
		finish();
	}
	start();
	if (write(pair[0], "a", 1) != 1 || fcntl(pair[1], F_SETFL, O_NONBLOCK)) exit(15);
	receive(2, MSG_WAITALL);
	receive(2, MSG_WAITALL | MSG_PEEK);
	receive(1, MSG_WAITALL | MSG_PEEK);
	receive(1, MSG_WAITALL);
	finish();
}

int main(void) {
	addresses();
	source = open("/dev/null", O_RDONLY);
	if (source < 0) return 2;
	for (int count = 0; count <= 2; count++) {
		start();
		sendfds(count, "abc");
		receive(0, MSG_PEEK);
		receive(2, MSG_PEEK);
		receive(2, 0);
		receive(1, 0);
		finish();
		start();
		sendfds(count, "");
		receive(1, MSG_DONTWAIT | MSG_PEEK);
		receive(1, MSG_DONTWAIT);
		receive(1, MSG_DONTWAIT);
		finish();
	}
	start();
	int kq = kqueue();
	struct kevent ev;
	EV_SET(&ev, pair[1], EVFILT_READ, EV_ADD, NOTE_LOWAT, 16, 0);
	if (kevent(kq, &ev, 1, NULL, 0, NULL)) return 11;
	sendfds(1, "");
	int events = kevent(kq, NULL, 0, &ev, 1, &(struct timespec){0});
	printf("control readiness %d data %ld\n", events, (long)ev.data);
	receive(1, MSG_DONTWAIT);
	close(kq);
	finish();
	start();
	int small = 8;
	if (setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof small)) return 12;
	sendfds(1, "x");
	finish();
	start();
	small = 20;
	if (setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof small) ||
	    fcntl(pair[0], F_SETFL, O_NONBLOCK)) return 16;
	sendfds(1, "abcdef");
	receive(8, MSG_DONTWAIT);
	finish();
	start();
	if (write(pair[0], "a", 1) != 1) return 3;
	sendfds(1, "b");
	sendfds(2, "cd");
	receive(16, MSG_WAITALL);
	receive(16, MSG_WAITALL);
	if (shutdown(pair[0], SHUT_WR)) return 4;
	receive(16, MSG_WAITALL);
	receive(16, MSG_WAITALL);
	finish();
	start();
	sendfds(1, "");
	sendfds(1, "d");
	shutdown(pair[0], SHUT_WR);
	for (int i = 0; i < 3; i++) receive(1, 0);
	finish();
	start();
	if (shutdown(pair[1], SHUT_RD)) return 9;
	sendfds(1, "discard");
	finish();
	start();
	printf("empty send %zd\n", send(pair[0], "", 0, 0));
	sendfds(2, "limit");
	struct rlimit lim;
	if (getrlimit(RLIMIT_NOFILE, &lim)) return 5;
	// Force the same allocation before lowering the limit. The dynamic
	// loader can leave a larger table behind on a restore image.
	if (dup2(source, 127) != 127 || close(127)) return 13;
	int freefd = dup(source);
	if (freefd < 0 || close(freefd)) return 6;
	lim.rlim_cur = freefd + 1;
	if (setrlimit(RLIMIT_NOFILE, &lim)) return 7;
	receive(8, MSG_DONTWAIT);
	receive(8, MSG_DONTWAIT);
	printf("free slot %d\n", dup(source) == freefd);
	int capacity = proc_pidinfo(getpid(), 1, 0, NULL, 0) / 8 - 20;
	printf("capacity %d\n", capacity);
	if (capacity < 1 || capacity > 256) return 10;
	lim.rlim_cur = capacity;
	if (setrlimit(RLIMIT_NOFILE, &lim)) return 8;
	sendfds(2, "full");
	while (dup(source) >= 0) {}
	receive(8, MSG_DONTWAIT);
	receive(8, MSG_DONTWAIT);
	finish();
	close(source);
	return 0;
}
