// Directional shutdown of connected and unconnected local datagrams.
// Every socket belongs to this process, and no filesystem path is bound.
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <unistd.h>

static int result(int n) { return n < 0 ? -errno : n; }

static int polled(int fd, short events) {
	struct pollfd p = {fd, events, 0};
	if (poll(&p, 1, 0) < 0) exit(1);
	return p.revents;
}

static void report(int fd) {
	int kq = kqueue();
	fd_set writes;
	FD_ZERO(&writes);
	FD_SET(fd, &writes);
	struct timeval zero = {0};
	printf("select write %d, ", select(fd + 1, NULL, &writes, NULL, &zero));
	int size;
	socklen_t len = sizeof size;
	if (getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, &len)) exit(1);
	printf("room %d, poll %x %x %x %x", size, polled(fd, POLLIN), polled(fd, POLLOUT),
	    polled(fd, POLLIN | POLLOUT), polled(fd, 0));
	for (int i = 0; i < 2; i++) {
		struct kevent change, event;
		struct timespec now = {0};
		EV_SET(&change, fd, i ? EVFILT_WRITE : EVFILT_READ, EV_ADD | EV_ONESHOT, 0, 0, NULL);
		int n = kevent(kq, &change, 1, &event, 1, &now);
		if (n < 0) exit(1);
		if (n) printf(", %s %ld eof %d error %u", i ? "write" : "read",
		    (long)event.data, !!(event.flags & EV_EOF), event.fflags);
	}
	puts("");
	close(kq);
}

static void run(int how) {
	int pair[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) exit(1);
	int fd = pair[0], peer = pair[1];
	if (send(peer, "abc", 3, 0) != 3) exit(1);
	printf("shutdown %d: %d", how, result(shutdown(fd, how)));
	printf(", repeat %d\n", result(shutdown(fd, how)));
	report(fd);
	report(peer);
	char buf[8];
	struct sockaddr_storage from;
	socklen_t fromlen = sizeof from;
	printf("read %d", result(recvfrom(fd, buf, sizeof buf, MSG_DONTWAIT, (struct sockaddr *)&from, &fromlen)));
	printf(" from %u", fromlen);
	printf(", sent %d", result(send(fd, "x", 1, 0)));
	printf(", peer read %d", result(recv(peer, buf, sizeof buf, MSG_DONTWAIT)));
	printf(", peer sent %d", result(send(peer, "xy", 2, 0)));
	printf(", read %d\n", result(recv(fd, buf, sizeof buf, MSG_DONTWAIT)));
	if (how == SHUT_WR || how == SHUT_RDWR) {
		printf("zero write %d", result(write(fd, "", 0)));
		printf(", unreadable write %d\n", result(write(fd, NULL, 1)));
	}
	printf("both after %d: %d\n", how, result(shutdown(fd, SHUT_RDWR)));
	report(fd);
	close(peer);
	report(fd);
	printf("after close, shutdown %d", result(shutdown(fd, SHUT_RDWR)));
	printf(", read %d", result(recv(fd, buf, sizeof buf, MSG_DONTWAIT)));
	printf(", read again %d\n", result(recv(fd, buf, sizeof buf, MSG_DONTWAIT)));
	close(fd);
}

int main(void) {
	signal(SIGPIPE, SIG_IGN);
	int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
	for (int how = -1; how <= 3; how++)
		printf("unconnected %d: %d\n", how, result(shutdown(fd, how)));
	close(fd);
	for (int how = 0; how <= 3; how++) run(how);
	return 0;
}
