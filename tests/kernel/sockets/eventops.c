// PF_SYSTEM / SYSPROTO_EVENT implements no bind, connect or send operation.
// Exclude all live events and test the empty receive queue only.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

struct filter { uint32_t vendor, class, subclass; };
enum { systemDomain = 32, eventProtocol = 1, nbio = 0x20000, skipFilter = 0x40000 };
#define setFilter _IOW('e', 2, struct filter)

static int result(ssize_t n) { return n < 0 ? -errno : (int)n; }

static void address(int s, struct sockaddr *addr, socklen_t size) {
	struct iovec part = {"x", 1};
	struct msghdr msg = {.msg_name = addr, .msg_namelen = size, .msg_iov = &part, .msg_iovlen = 1};
	printf("%s %u bind %d", addr ? "address" : "null", size, result(bind(s, addr, size)));
	printf(" connect %d", result(connect(s, addr, size)));
	printf(" sendto %d", result(sendto(s, "x", 1, 0, addr, size)));
	printf(" sendmsg %d\n", result(sendmsg(s, &msg, 0)));
}

static void receive(int s, int flags, int size) {
	char data[4];
	struct sockaddr from = {0};
	socklen_t len = sizeof from;
	struct iovec iov = {data, size};
	struct msghdr msg = {.msg_name = &from, .msg_namelen = len, .msg_iov = &iov, .msg_iovlen = 1};
	int r = result(recvfrom(s, data, size, flags, &from, &len));
	int m = result(recvmsg(s, &msg, flags));
	printf("receive %x size %d from %d/%u msg %d/%u/%x\n", flags, size, r, len, m, msg.msg_namelen, msg.msg_flags);
}

int main(void) {
	int s = socket(systemDomain, SOCK_RAW, eventProtocol);
	struct filter none = {1, 0x7fff, 0x7fff};
	if (s < 0 || ioctl(s, setFilter, &none)) return 1;
	uint8_t bytes[256] = {16, systemDomain};
	struct sockaddr *addr = (struct sockaddr *)bytes;
	int sizes[] = {0, 1, 2, 16, 128, 129, 255, 256};
	for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++) {
		address(s, addr, sizes[i]);
		address(s, NULL, sizes[i]);
	}
	printf("listen %d accept %d\n", result(listen(s, 1)), result(accept(s, NULL, NULL)));
	for (int how = -1; how <= 3; how++) printf("shutdown %d %d\n", how, result(shutdown(s, how)));
	socklen_t n = 16;
	printf("name %d null length %d peer %d null length %d\n",
	    result(getsockname(s, addr, &n)), result(getsockname(s, addr, NULL)),
	    result(getpeername(s, addr, &n)), result(getpeername(s, addr, NULL)));
	printf("send %d empty %d oob %d denied %d\n", result(send(s, "x", 1, 0)),
	    result(send(s, "", 0, 0)), result(send(s, "x", 1, MSG_OOB)), result(send(s, "x", 1, skipFilter)));
	char control[1031] = {0};
	struct iovec part = {"x", 1};
	struct msghdr msg = {.msg_iov = &part, .msg_iovlen = 1, .msg_control = control};
	int counts[] = {0, 11, 12, 1030, 1031};
	for (unsigned i = 0; i < sizeof counts / sizeof *counts; i++) {
		msg.msg_controllen = counts[i];
		printf("control %d sendmsg %d\n", counts[i], result(sendmsg(s, &msg, 0)));
	}
	int kq = kqueue();
	struct kevent change, got = {0};
	struct timespec now = {0};
	EV_SET(&change, s, EVFILT_WRITE, EV_ADD, 0, 0, NULL);
	int ready = kevent(kq, &change, 1, &got, 1, &now);
	printf("write ready %d space %ld\n", ready, (long)got.data);
	close(kq);
	receive(s, nbio, 4);
	receive(s, MSG_DONTWAIT, 0);
	for (uint32_t flag = 1; flag; flag <<= 1) receive(s, flag | MSG_DONTWAIT, 4);
	int options[] = {SO_SNDBUF, SO_RCVBUF, SO_SNDLOWAT, SO_RCVLOWAT, SO_NREAD, SO_NWRITE,
	    0x1112, SO_TYPE, SO_ERROR, SO_NOSIGPIPE, SO_ACCEPTCONN};
	for (unsigned i = 0; i < sizeof options / sizeof *options; i++) {
		int value = -1;
		n = sizeof value;
		int r = result(getsockopt(s, SOL_SOCKET, options[i], &value, &n));
		printf("option %x %d/%d\n", options[i], r, value);
	}
	int limits[] = {1234, 1234, 0, -1, 8388609, 8388609, 8388608, 4096};
	for (unsigned i = 0; i < sizeof limits / sizeof *limits; i++) {
		int v[2] = {limits[i], 0}, len = i == 0 ? 3 : i == 1 ? 8 : 4;
		int r = result(setsockopt(s, SOL_SOCKET, SO_RCVBUF, v, len));
		n = sizeof v[0];
		if (getsockopt(s, SOL_SOCKET, SO_RCVBUF, v, &n)) return 2;
		printf("set %d length %d result %d size %d\n", limits[i], len, r, v[0]);
	}
	close(s);
	return 0;
}
