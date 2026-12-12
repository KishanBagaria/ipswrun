// Local datagrams where payload and SCM_RIGHTS fit separately but the
// atomic record is too large. Keep the peer empty and bound every wait.
#include "../proc/socketinfo.h"
#include <sys/time.h>
#include <signal.h>

struct msghdr_x {
	struct msghdr h;
	size_t len;
};
ssize_t sendmsg_x(int, const struct msghdr_x *, unsigned, int);

static void ring(int sig) { (void)sig; }
static int result(int n) { return n < 0 ? -errno : n; }
static int getint(int s, int opt) {
	int v;
	socklen_t n = sizeof v;
	if (getsockopt(s, SOL_SOCKET, opt, &v, &n)) exit(1);
	return v;
}
static void set(int s, int opt, int value) {
	if (setsockopt(s, SOL_SOCKET, opt, &value, sizeof value)) exit(2);
}
static void timeout(int s, long sec, int usec, int len) {
	struct timeval tv[2] = {{sec, usec}};
	int r = result(setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, len));
	socklen_t n = sizeof tv[0];
	if (getsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, &n)) exit(3);
	printf("time %ld.%d/%d = %d now %ld.%d/%d\n", sec, usec, len, r, tv[0].tv_sec, tv[0].tv_usec, n);
}
static void attempt(int tx, int rx, int fd, int bytes, int flags) {
	int control[] = {16, SOL_SOCKET, SCM_RIGHTS, fd};
	static char data[9000];
	struct iovec part = {data, bytes};
	struct msghdr msg = {.msg_iov = &part, .msg_iovlen = 1,
	    .msg_control = control, .msg_controllen = sizeof control};
	int n = result(sendmsg(tx, &msg, flags));
	struct buffer sb = get(3, rx).receive;
	printf("data %d %s flags%x = %d queued %u/%u\n", bytes, fd < 0 ? "invalid" : "fd", flags, n, sb.count, sb.memory);
	if (n >= 0) {
		memset(control, 0, sizeof control);
		if (recvmsg(rx, &msg, MSG_DONTWAIT) != n || msg.msg_controllen != 16 || control[3] < 3 || close(control[3])) exit(4);
	}
}
static void batch(int s, int r, int fd, int bytes) {
	static char data[9000];
	struct iovec part = {data, bytes};
	int control[] = {16, SOL_SOCKET, SCM_RIGHTS, fd};
	struct msghdr_x msg = {{.msg_iov = &part, .msg_iovlen = 1,
	    .msg_control = control, .msg_controllen = sizeof control}, 0};
	int n = result(sendmsg_x(s, &msg, 1, MSG_DONTWAIT));
	printf("batch %d = %d\n", bytes, n);
	if (n == 1) {
		memset(control, 0, sizeof control);
		if (recvmsg(r, &msg.h, MSG_DONTWAIT) != bytes || msg.h.msg_controllen != 16 || control[3] < 3 || close(control[3])) exit(11);
	}
}
// An unconnected sendmsg_x checks payload plus controls before looking
// up the destination. MSG_NBIO must survive the per-message path.
static void unconnected(int fd) {
	int s = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (s < 0) exit(12);
	timeout(s, 0, 30000, 16);
	struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = "/dev/null/no-socket"};
	char data[2048] = {0};
	struct iovec part = {data, sizeof data};
	int control[] = {16, SOL_SOCKET, SCM_RIGHTS, fd};
	struct msghdr_x msg = {{.msg_name = &addr, .msg_namelen = sizeof addr,
	    .msg_iov = &part, .msg_iovlen = 1,
	    .msg_control = control, .msg_controllen = sizeof control}, 0};
	printf("unconnected NBIO %d", result(sendmsg_x(s, &msg, 1, 0x20000)));
	set(s, SO_SNDBUF, 15);
	part.iov_len = 1;
	printf(" control %d\n", result(sendmsg_x(s, &msg, 1, MSG_DONTWAIT)));
	close(s);
}
static void state(int s) {
	struct buffer b = get(3, s).send;
	printf("send %d low %d record %u/%u/%u flags%x timeout%u\n",
	    getint(s, SO_SNDBUF), getint(s, SO_SNDLOWAT), b.high, b.max, b.low, b.flags, b.timeout);
}
int main(void) {
	int f[2], source[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, f) || pipe(source)) return 5;
	int s = f[0], r = f[1], fd = source[1];
	state(s);
	struct sigaction action = {.sa_handler = ring};
	struct itimerval timer = {.it_value.tv_usec = 50000, .it_interval.tv_usec = 50000}, off = {0};
	if (sigaction(SIGALRM, &action, NULL) || setitimer(ITIMER_REAL, &timer, NULL)) return 9;
	attempt(s, r, fd, 2033, 0);
	if (setitimer(ITIMER_REAL, &off, NULL)) return 10;
	timeout(s, 0, 1, 8);
	timeout(s, 0, 1000, 18);
	timeout(s, -1, 0, 16);
	timeout(s, 0, -1, 16);
	timeout(s, 0, 1000000, 16);
	timeout(s, 0, 30000, 16);
	state(s);
	attempt(s, r, fd, 2032, 0);
	attempt(s, r, fd, 2033, 0);
	attempt(s, r, fd, 2048, MSG_DONTWAIT);
	attempt(s, r, fd, 2048, 0x20000); // MSG_NBIO
	attempt(s, r, fd, 2049, 0);
	attempt(s, r, -1, 2032, 0);
	attempt(s, r, -1, 2033, 0);
	attempt(s, r, -1, 2049, 0);
	batch(s, r, fd, 2048);
	batch(s, r, fd, 2049);
	if (fcntl(s, F_SETFL, O_NONBLOCK)) return 6;
	attempt(s, r, fd, 2033, 0);
	if (fcntl(s, F_SETFL, 0)) return 7;
	int zero = 0;
	printf("zero buffer %d\n", result(setsockopt(s, SOL_SOCKET, SO_SNDBUF, &zero, sizeof zero)));
	set(s, SO_SNDLOWAT, 90);
	set(s, SO_SNDBUF, 32);
	state(s);
	attempt(s, r, fd, 16, 0);
	attempt(s, r, fd, 17, 0);
	set(s, SO_SNDBUF, 15);
	state(s);
	attempt(s, r, fd, 0, 0);
	set(s, SO_SNDBUF, 8192);
	set(r, SO_RCVBUF, 16384);
	state(s);
	batch(s, r, fd, 2049);
	static char plain[8193];
	printf("send %d", result(send(s, plain, 8192, 0)));
	printf(" recv %d", result(recv(r, plain, sizeof plain, MSG_DONTWAIT)));
	printf(" over %d\n", result(send(s, plain, 8193, 0)));
	int sizes[] = {2049, 3000, 4096, 4097, 7000, 8176, 8177};
	for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++) attempt(s, r, fd, sizes[i], 0);
	unconnected(fd);
	close(source[1]);
	char b;
	if (fcntl(source[0], F_SETFL, O_NONBLOCK) || read(source[0], &b, 1) != 0) return 8;
	close(source[0]);
	close(s);
	close(r);
	return 0;
}
