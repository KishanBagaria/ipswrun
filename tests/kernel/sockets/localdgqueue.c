// A local datagram peer that closes leaves a pending error. Compare
// watches installed before and after the close without blocking.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <unistd.h>

static int watch(int fd, int filter, int flags) {
	int kq = kqueue();
	struct kevent event;
	EV_SET(&event, fd, filter, EV_ADD | flags, 0, 0, NULL);
	if (kevent(kq, &event, 1, NULL, 0, NULL)) exit(1);
	return kq;
}

static void check(const char *label, int kq) {
	struct kevent event;
	struct timespec now = {0};
	int n = kevent(kq, NULL, 0, &event, 1, &now);
	if (n < 0) exit(1);
	printf("%s %d", label, n);
	if (n) printf(" data %ld flags %#x fflags %#x", (long)event.data, event.flags, event.fflags);
	puts("");
}

static int pending(int fd) {
	int error;
	socklen_t size = sizeof error;
	if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size)) exit(1);
	return error;
}

static void run(int queued) {
	int pair[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) exit(1);
	int fd = pair[0], peer = pair[1];
	int level = watch(fd, EVFILT_READ, 0);
	int edge = watch(fd, EVFILT_READ, EV_CLEAR);
	int writes = watch(fd, EVFILT_WRITE, EV_CLEAR);
	printf("queued %d\n", queued);
	check("before", level);
	check("write", writes);
	if (queued && send(peer, "abc", 3, 0) != 3) exit(1);
	close(peer);
	check("existing", level);
	check("existing edge", edge);
	check("existing write", writes);
	int fresh = watch(fd, EVFILT_READ, 0);
	int write = watch(fd, EVFILT_WRITE, 0);
	check("fresh", fresh);
	check("fresh again", fresh);
	check("fresh write", write);
	char buf[8];
	if (queued) {
		printf("received %zd\n", recv(fd, buf, sizeof buf, MSG_DONTWAIT));
		check("drained", level);
		check("drained edge", edge);
		check("drained fresh", fresh);
	}
	ssize_t n = recv(fd, buf, sizeof buf, MSG_PEEK | MSG_DONTWAIT);
	printf("peek %zd error %d\n", n, n < 0 ? errno : 0);
	check("after peek", fresh);
	printf("pending %d\n", pending(fd));
	printf("pending again %d\n", pending(fd));
	check("cleared", fresh);
	check("cleared write", write);
	close(level); close(edge); close(writes); close(fresh); close(write); close(fd);
}

int main(void) {
	run(0);
	run(1);
	return 0;
}
