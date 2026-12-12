// PF_SYSTEM/SYSPROTO_CONTROL, using only a loopback source-address query.
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

// sys/kern_control.h is absent from the iPhone SDK.
struct ctl_info { unsigned id; char name[96]; };
struct sockaddr_ctl {
	unsigned char len, family;
	unsigned short system;
	unsigned id, unit, reserved[5];
};
#define CTLIOCGINFO _IOWR('N', 3, struct ctl_info)
static struct sockaddr_ctl to = {sizeof to, AF_SYSTEM, 2};
static struct sockaddr *addr = (void *)&to;
static unsigned char req[2049] = {2,0,0,0,0,0,0,0,16,AF_INET,0,0,127,0,0,1};

static int result(int r) { return r < 0 ? -errno : r; }

static int number(int s, int level, int opt) {
	int n = -1;
	socklen_t len = sizeof n;
	return getsockopt(s, level, opt, &n, &len) ? -errno : n;
}

static int peer(int s) {
	struct sockaddr_ctl a = {0};
	socklen_t len = sizeof a;
	if (getpeername(s, (void *)&a, &len)) return -errno;
	return len == sizeof a && a.id == to.id && a.unit && a.family == AF_SYSTEM && a.system == 2;
}

static int drain(int s) {
	char buf[80];
	return result(recv(s, buf, sizeof buf, MSG_DONTWAIT));
}

static void state(int s) {
	struct sockaddr_ctl a;
	socklen_t len = sizeof a;
	printf("name %d peer %d listen %d accept %d\n",
	       result(getsockname(s, (void *)&a, &len)), peer(s),
	       result(listen(s, 1)), result(accept(s, NULL, NULL)));
	printf("options");
	int opts[] = {SO_TYPE, SO_ERROR, SO_ACCEPTCONN, SO_SNDBUF, SO_RCVBUF, SO_SNDLOWAT, SO_RCVLOWAT, SO_NREAD, SO_NWRITE};
	for (unsigned i = 0; i < sizeof opts / sizeof *opts; i++)
		printf(" %d", number(s, SOL_SOCKET, opts[i]));
	printf(" control %d other %d\n", number(s, 2, 77), number(s, 77, 1));
	struct pollfd pollfd = {s, POLLIN|POLLOUT, 0};
	poll(&pollfd, 1, 0);
	printf("poll %d\n", pollfd.revents);
}

static void messages(int s) {
	struct iovec parts[] = {{req, 4}, {req+4, 32}};
	struct msghdr msg = {.msg_iov = parts, .msg_iovlen = 2};
	int flags[] = {0, MSG_DONTWAIT, MSG_PEEK, MSG_OOB, MSG_EOR, MSG_WAITALL, MSG_DONTROUTE, 0x20000, 0x40000};
	for (unsigned i = 0; i < sizeof flags / sizeof *flags; i++) {
		int sent = result(sendmsg(s, &msg, flags[i]));
		char buf[80];
		struct iovec into = {buf, sizeof buf};
		struct msghdr m = {.msg_iov = &into, .msg_iovlen = 1};
		int got = result(recvmsg(s, &m, flags[i] | MSG_DONTWAIT));
		printf("flag %#x send %d receive %d marks %#x left %d\n", flags[i], sent, got, m.msg_flags, drain(s));
	}
	msg.msg_name = addr;
	msg.msg_namelen = sizeof to;
	printf("address %d", result(sendmsg(s, &msg, 0)));
	printf(" reply %d", drain(s));
	printf(" sendto %d", result(sendto(s, req, 36, 0, addr, sizeof to)));
	printf(" reply %d\n", drain(s));
	char control[16] = {0};
	msg.msg_control = (void *)(uintptr_t)1;
	msg.msg_controllen = sizeof control;
	printf("unreadable control %d\n", result(sendmsg(s, &msg, 0)));
	msg.msg_control = control;
	for (int n = 0; n <= 16; n += 8) {
		msg.msg_controllen = n;
		printf("control %d send %d", n, result(sendmsg(s, &msg, 0)));
		printf(" reply %d\n", drain(s));
	}
	int sizes[] = {0, 35, 37, 2048, 2049};
	for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++) {
		printf("size %d send %d", sizes[i], result(send(s, req, sizes[i], MSG_DONTWAIT)));
		printf(" reply %d\n", drain(s));
	}
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	int s = socket(PF_SYSTEM, SOCK_DGRAM, 2);
	struct ctl_info info = {.name = "com.apple.netsrc"};
	if (ioctl(s, CTLIOCGINFO, &info)) return 1;
	to.id = info.id;
	state(s);
	int size = 1024;
	printf("resize %d", result(setsockopt(s, SOL_SOCKET, SO_RCVBUF, &size, sizeof size)));
	printf(" holds %d\n", number(s, SOL_SOCKET, SO_RCVBUF));
	messages(s);
	for (int how = -1; how <= 2; how++) printf("shutdown %d %d\n", how, result(shutdown(s, how)));
	for (int i = 0; i <= 1; i++) {
		struct sockaddr *bad = (void *)(uintptr_t)i;
		printf("address ptr %d bind %d connect %d\n", i, result(bind(s, bad, sizeof to)), result(connect(s, bad, sizeof to)));
	}
	int sizes[] = {0,1,2,16,31,33,256};
	char storage[256] = {0};
	memcpy(storage, addr, sizeof to);
	for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++)
		printf("address length %d bind %d connect %d\n", sizes[i], result(bind(s, (void *)storage, sizes[i])), result(connect(s, (void *)storage, sizes[i])));
	printf("bind %d\n", result(bind(s, addr, sizeof to)));
	state(s);
	// ctl_setup_kctl has already resolved the controller, so the
	// following address is copied but no longer used for lookup.
	to.id = 0;
	printf("connect %d\n", result(connect(s, addr, sizeof to)));
	to.id = info.id;
	state(s);
	struct sockaddr_ctl taken = {0};
	socklen_t len = sizeof taken;
	if (getpeername(s, (void *)&taken, &len)) return 1;
	int second = socket(PF_SYSTEM, SOCK_DGRAM, 2);
	printf("collision %d\n", result(connect(second, (void *)&taken, sizeof taken)));
	printf("again %d bind %d\n", result(connect(s, addr, sizeof to)), result(bind(s, addr, sizeof to)));
	messages(s);
	for (int how = 2; how >= 0; how--) printf("shutdown %d %d\n", how, result(shutdown(s, how)));
	state(s);
	close(s);
	printf("reuse %d\n", result(connect(second, (void *)&taken, sizeof taken)));
	struct sockaddr_ctl reused = {0};
	len = sizeof reused;
	printf("same unit %d\n", !getpeername(second, (void *)&reused, &len) && taken.unit == reused.unit);
	close(second);
	s = socket(PF_SYSTEM, SOCK_DGRAM, 2);
	to.system = 77;
	to.family = AF_INET;
	printf("other family %d", result(connect(s, addr, sizeof to)));
	printf(" peer %d\n", peer(s));
	close(s);
	s = socket(PF_SYSTEM, SOCK_DGRAM, 2);
	strcpy(info.name, "com.apple.network.statistics");
	if (ioctl(s, CTLIOCGINFO, &info)) return 1;
	to = (struct sockaddr_ctl){sizeof to, AF_SYSTEM, 2, info.id};
	printf("statistics %d\n", result(connect(s, addr, sizeof to)));
	printf("write shutdown %d read shutdown %d\n", result(shutdown(s, SHUT_WR)), result(shutdown(s, SHUT_RD)));
	close(s);
	return 0;
}
