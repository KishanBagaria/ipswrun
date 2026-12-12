// SIGIO on UDP. Send only between the probe's own bound loopback
// sockets, and direct every asynchronous notification to our own PID.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t count, sender, uid, code, status;

static void caught(int sig, siginfo_t *info, void *ctx) {
	count++;
	sender = info->si_pid;
	uid = info->si_uid;
	code = info->si_code;
	status = info->si_status;
}

static void call(const char *what, int n) {
	int result = n < 0 ? -errno : n;
	int signals = count;
	count = 0;
	printf("%s %d io %d", what, result, signals);
	if (signals) printf(" code %d sender %s uid %s status %d", code,
	                    sender == getpid() ? "self" : sender == 0 ? "zero" : "other",
	                    uid == 0 ? "zero" : uid == getuid() ? "self" : "other", status);
	puts("");
}

// A loopback write can return before the receiver is notified. Wait for
// SIGIO on the watched end, or for a readable packet on an unwatched one.
static void packet(const char *what, int n, int receiver) {
	if (n < 0) exit(7);
	for (int i = 0; i < 100; i++) {
		char b;
		if (receiver < 0 ? count != 0 : recv(receiver, &b, 1, MSG_PEEK) >= 0) break;
		usleep(1000);
	}
	call(what, n);
}

static int endpoint(int family, struct sockaddr_storage *storage, int async) {
	int fd = socket(family, SOCK_DGRAM, 0);
	if (fd < 0) exit(1);
	if (async && fcntl(fd, F_SETOWN, getpid())) exit(2);
	if (fcntl(fd, F_SETFL, O_NONBLOCK | (async ? O_ASYNC : 0))) exit(3);
	struct sockaddr *a = (void *)storage;
	if (family == AF_INET) {
		struct sockaddr_in *v4 = (void *)storage;
		v4->sin_len = sizeof *v4;
		v4->sin_family = family;
		v4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	} else {
		struct sockaddr_in6 *v6 = (void *)storage;
		v6->sin6_len = sizeof *v6;
		v6->sin6_family = family;
		v6->sin6_addr = in6addr_loopback;
	}
	socklen_t len = a->sa_len;
	if (bind(fd, a, len) || getsockname(fd, a, &len)) exit(4);
	return fd;
}

static void check(int family) {
	struct sockaddr_storage left = {0}, right = {0};
	int a = endpoint(family, &left, 1), b = endpoint(family, &right, 0);
	struct sockaddr *to = (void *)&right, *from = (void *)&left;
	char buf[16];
	int one = 1, off = 0, high = 100, ten = 10, six = 6;
	printf("owner self %d bind io %d\n", fcntl(a, F_GETOWN) == getpid(), count);
	count = 0;
	packet("sendto", sendto(a, "a", 1, 0, to, to->sa_len), b);
	call("peer read", read(b, buf, sizeof buf));
	packet("incoming", sendto(b, "b", 1, 0, from, from->sa_len), -1);
	call("read", read(a, buf, sizeof buf));
	call("connect", connect(a, to, to->sa_len));
	call("reconnect", connect(a, to, to->sa_len));
	struct sockaddr_storage unspecified = right;
	unspecified.ss_family = AF_UNSPEC;
	call("disconnect", connect(a, (void *)&unspecified, to->sa_len));
	call("connect again", connect(a, to, to->sa_len));
	call("peer connect", connect(b, from, from->sa_len));
	call("send low", setsockopt(a, SOL_SOCKET, SO_SNDLOWAT, &one, sizeof one));
	call("receive low empty", setsockopt(a, SOL_SOCKET, SO_RCVLOWAT, &high, sizeof high));
	packet("write", write(a, "a", 1), b);
	call("peer drain", read(b, buf, sizeof buf));
	packet("first", write(b, "abc", 3), -1);
	packet("second", write(b, "def", 3), -1);
	call("receive low high", setsockopt(a, SOL_SOCKET, SO_RCVLOWAT, &high, sizeof high));
	call("receive low above payload", setsockopt(a, SOL_SOCKET, SO_RCVLOWAT, &ten, sizeof ten));
	call("receive low equal payload", setsockopt(a, SOL_SOCKET, SO_RCVLOWAT, &six, sizeof six));
	call("receive low ready", setsockopt(a, SOL_SOCKET, SO_RCVLOWAT, &one, sizeof one));
	call("peek", recv(a, buf, sizeof buf, MSG_PEEK));
	call("truncate", read(a, buf, 1));
	call("drain", read(a, buf, sizeof buf));
	call("empty", read(a, buf, sizeof buf));
	packet("zero", write(b, "", 0), -1);
	call("drain zero", read(a, buf, sizeof buf));
	int other = dup(a);
	if (other < 0) exit(5);
	call("disable", ioctl(other, FIOASYNC, &off));
	packet("disabled", write(b, "x", 1), a);
	call("enable", ioctl(a, FIOASYNC, &one));
	call("drain dup", read(other, buf, sizeof buf));
	call("close dup", close(other));
	packet("enabled", write(b, "x", 1), -1);
	call("shutdown read", shutdown(a, SHUT_RD));
	call("discarded", write(b, "y", 1));
	call("shutdown write", shutdown(a, SHUT_WR));
	call("shutdown again", shutdown(a, SHUT_RDWR));
	call("peer close", close(b));
	call("close", close(a));
}

int main(void) {
	struct sigaction action = {.sa_sigaction = caught, .sa_flags = SA_SIGINFO | SA_RESTART};
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGIO, &action, NULL)) return 6;
	puts("IPv4");
	check(AF_INET);
	puts("IPv6");
	check(AF_INET6);
	return 0;
}
