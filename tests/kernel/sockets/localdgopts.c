// Only a private local datagram pair. Observe the first record, the total
// packet count and both endpoints' send queues as the receiver drains.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <poll.h>
#include <sys/event.h>
#include <unistd.h>

#ifndef SO_NUMRCVPKT
#define SO_NUMRCVPKT 0x1112
#endif

static int result(ssize_t r) { return r < 0 ? -errno : (int)r; }

static int get(int fd, int option) {
	int value = 0;
	socklen_t n = sizeof value;
	if (getsockopt(fd, SOL_SOCKET, option, &value, &n)) return -errno;
	if (n != sizeof value) exit(1);
	return value;
}

static void state(int tx, int rx) {
	printf("first %d, packets %d, sender pending %d, receiver pending %d\n",
	    get(rx, SO_NREAD), get(rx, SO_NUMRCVPKT), get(tx, SO_NWRITE), get(rx, SO_NWRITE));
}

static void readone(int fd, int flags, int room) {
	char bytes[32] = {0};
	struct iovec part = {bytes, room};
	struct msghdr msg = {.msg_iov = &part, .msg_iovlen = 1};
	int n = result(recvmsg(fd, &msg, flags | MSG_DONTWAIT));
	printf("recv %#x room %d: %d, flags %#x, first byte %d\n",
	    flags, room, n, msg.msg_flags, bytes[0]);
}

int main(void) {
	int pair[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return 1;
	int tx = pair[0], rx = pair[1];
	printf("low water send %d, receive %d\n", get(tx, SO_SNDLOWAT), get(rx, SO_RCVLOWAT));
	state(tx, rx);
	printf("out of band send %d\n", result(send(tx, "a", 1, MSG_OOB)));
	readone(rx, MSG_OOB, 8);
	printf("without routing %d\n", result(send(tx, "abc", 3, MSG_DONTROUTE)));
	if (send(tx, "", 0, 0) || send(tx, "defgh", 5, 0) != 5) return 1;
	state(tx, rx);
	readone(rx, MSG_OOB | MSG_PEEK, 8);
	readone(rx, MSG_WAITALL | MSG_PEEK, 8);
	state(tx, rx);
	readone(rx, MSG_WAITALL, 8);
	state(tx, rx);
	readone(rx, MSG_WAITALL, 8);
	state(tx, rx);
	readone(rx, MSG_WAITALL, 2);
	state(tx, rx);
	readone(rx, MSG_WAITALL, 8);
	int room = 1024;
	if (setsockopt(rx, SOL_SOCKET, SO_RCVBUF, &room, sizeof room)) return 1;
	for (int i = 0; i < 6; i++) {
		int values[2] = {(int[]){-1, 0, 4, 10000, 9, 10}[i], 0};
		socklen_t len = i == 4 ? 8 : i == 5 ? 2 : 4;
		int r = result(setsockopt(tx, SOL_SOCKET, SO_SNDLOWAT, values, len));
		struct pollfd pollfd = {tx, POLLOUT, 0};
		if (poll(&pollfd, 1, 0) < 0) return 1;
		int kq = kqueue();
		struct kevent change, event;
		struct timespec now = {0};
		EV_SET(&change, tx, EVFILT_WRITE, EV_ADD, 0, 0, NULL);
		int n = kevent(kq, &change, 1, &event, 1, &now);
		if (n < 0) return 1;
		printf("send low water %d length %u: %d, now %d, poll %x space %ld\n",
		    values[0], len, r, get(tx, SO_SNDLOWAT), pollfd.revents, n ? (long)event.data : 0L);
		close(kq);
	}
	if (shutdown(rx, SHUT_RD)) return 1;
	printf("receive low water after shutdown %d\n", get(rx, SO_RCVLOWAT));
	state(tx, rx);
	close(tx);
	close(rx);
	return 0;
}
