// A zero-byte datagram is a record, distinct from an empty queue. Check
// the payload, address, truncation, readability and consumption separately.
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

static int result(ssize_t n) { return n < 0 ? -errno : (int)n; }

static void state(int fd) {
	struct pollfd p = {fd, POLLIN, 0};
	int waiting;
	if (ioctl(fd, FIONREAD, &waiting) || poll(&p, 1, 0) < 0) exit(1);
	int kq = kqueue();
	struct kevent change, event;
	EV_SET(&change, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
	struct timespec now = {0};
	int n = kevent(kq, &change, 1, &event, 1, &now);
	if (n < 0) exit(1);
	printf(", queued %d poll %d payload %ld\n", waiting, p.revents, n ? (long)event.data : -1L);
	close(kq);
}

static void receive(int fd, int room, int peek) {
	char data[8] = {0};
	struct sockaddr_storage name = {0};
	struct iovec part = {room ? data : NULL, room};
	struct msghdr h = {.msg_name = &name, .msg_namelen = sizeof name, .msg_iov = &part, .msg_iovlen = 1};
	int n = result(recvmsg(fd, &h, MSG_DONTWAIT | (peek ? MSG_PEEK : 0)));
	printf("room %d peek %d: %d, flags %#x name %u family %d", room, peek, n,
	    h.msg_flags, h.msg_namelen, name.ss_family);
	state(fd);
}

int main(void) {
	int pair[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return 1;
	int tx = pair[0], rx = pair[1];
	receive(rx, 0, 0);
	receive(rx, 0, 1);
	receive(rx, 8, 0);
	printf("empty write %d", result(write(tx, NULL, 0)));
	state(rx);
	receive(rx, 0, 1);
	receive(rx, 8, 1);
	receive(rx, 0, 0);
	printf("empty send %d", result(send(tx, NULL, 0, 0)));
	state(rx);
	receive(rx, 8, 0);
	struct iovec part = {NULL, 0};
	struct msghdr h = {.msg_iov = &part, .msg_iovlen = 1};
	printf("empty sendmsg %d", result(sendmsg(tx, &h, 0)));
	state(rx);
	printf("data send %d", result(send(tx, "abc", 3, 0)));
	state(rx);
	printf("zero read %d", result(read(rx, NULL, 0)));
	state(rx);
	receive(rx, 0, 1);
	receive(rx, 0, 0);
	receive(rx, 8, 0);
	struct sockaddr_storage addr = {0};
	socklen_t len = sizeof addr;
	printf("empty queue recvfrom %d", result(recvfrom(rx, NULL, 0, MSG_DONTWAIT, (struct sockaddr *)&addr, &len)));
	printf(" name %u\n", len);
	for (int size = 15; size <= 16; size++) {
		if (setsockopt(rx, SOL_SOCKET, SO_RCVBUF, &size, sizeof size)) return 1;
		printf("room %d empty writev %d", size, result(writev(tx, &part, 1)));
		state(rx);
	}
	receive(rx, 8, 0);
	close(tx);
	receive(rx, 0, 1);
	receive(rx, 0, 0);
	receive(rx, 0, 0);
	close(rx);
	return 0;
}
