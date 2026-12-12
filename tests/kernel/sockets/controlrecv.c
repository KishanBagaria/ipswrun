// Control datagrams have a record boundary but no sender address. Exercise
// peeking, truncation and scatter reads on the kernel's netsrc replies.
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

// sys/kern_control.h is not in the iPhone SDK.
struct ctl_info { unsigned id; char name[96]; };
struct sockaddr_ctl {
	unsigned char len, family;
	unsigned short system;
	unsigned id, unit, reserved[5];
};
#define CTLIOCGINFO _IOWR('N', 3, struct ctl_info)

static int fd;
static int waiting(void) {
	int n = -1;
	socklen_t len = sizeof n;
	return getsockopt(fd, SOL_SOCKET, SO_NREAD, &n, &len) < 0 ? -errno : n;
}

static int ask(void) {
	struct {
		unsigned version, interface;
		union { struct sockaddr_in v4; struct sockaddr_in6 v6; } to;
	} q = { .version = 2 };
	q.to.v4.sin_len = sizeof q.to.v4;
	q.to.v4.sin_family = AF_INET;
	q.to.v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	return send(fd, &q, sizeof q, 0) < 0 ? -errno : 0;
}

static void receive(const char *label, size_t room, int flags) {
	unsigned char data[80] = {0}, from[64] = {0xa5}, control[32] = {0xa5};
	struct iovec parts[] = {{data, !!room}, {data+1, room - !!room}};
	struct msghdr msg = {.msg_name = from, .msg_namelen = sizeof from,
	    .msg_iov = parts, .msg_iovlen = 2, .msg_control = control, .msg_controllen = sizeof control};
	ssize_t n = recvmsg(fd, &msg, flags);
	if (n < 0) printf("%s: errno %d\n", label, errno);
	else printf("%s: %zd bytes, flags %#x, first %u %u, name %u, control %u, untouched %d, pending %d\n",
	    label, n, msg.msg_flags, data[0], data[1], msg.msg_namelen, msg.msg_controllen,
	    from[0] == 0xa5 && control[0] == 0xa5, waiting());
}

int main(void) {
	fd = socket(PF_SYSTEM, SOCK_DGRAM, 2);
	struct ctl_info info = {.name = "com.apple.netsrc"};
	if (ioctl(fd, CTLIOCGINFO, &info)) return 1;
	struct sockaddr_ctl to = {sizeof to, AF_SYSTEM, 2, info.id};
	printf("before connect: %d\n", waiting());
	if (connect(fd, (struct sockaddr *)&to, sizeof to)) return 1;
	printf("empty: %d\n", waiting());
	receive("nonblocking", 80, MSG_DONTWAIT);
	receive("empty no room", 0, MSG_DONTWAIT);
	if (ask() || ask()) return 1;
	receive("short peek", 8, MSG_PEEK | MSG_DONTWAIT);
	receive("full peek", 80, MSG_PEEK);
	receive("short", 8, 0);
	receive("full", 80, MSG_DONTWAIT);
	if (ask()) return 1;
	receive("no room", 0, 0);
	if (ask()) return 1;
	unsigned char buf[80];
	struct sockaddr_ctl from = {.len = 0xa5};
	socklen_t len = sizeof from;
	ssize_t n = recvfrom(fd, buf, sizeof buf, MSG_PEEK, (struct sockaddr *)&from, &len);
	printf("peek from: %zd name %u untouched %d pending %d\n", n, len, from.len == 0xa5, waiting());
	receive("wait all", 80, MSG_WAITALL);
	struct timeval timeout = {0, 50000};
	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout)) return 1;
	receive("timeout", 80, 0);
	if (ask()) return 1;
	if (shutdown(fd, SHUT_RD)) return 1;
	receive("shut", 80, MSG_DONTWAIT);
	printf("after shutdown: send %d\n", ask());
	return 0;
}
