// SIGIO on private local socketpairs. Only the probe itself receives signals.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <unistd.h>

static volatile sig_atomic_t count, code, sender, uid, status;

static void caught(int sig, siginfo_t *info, void *context) {
	count++;
	code = info->si_code;
	sender = info->si_pid;
	uid = info->si_uid;
	status = info->si_status;
}

static int result(int n) { return n < 0 ? -errno : n; }
static int normalized(int n) { return n == getpid() ? 1 : n; }

static void call(const char *what, int n) {
	int r = result(n), signals = count;
	count = 0;
	printf("%s %d io %d", what, r, signals);
	if (signals) printf(" code %d sender %d uid %d status %d", code, normalized(sender), uid == getuid() ? 1 : uid, status);
	puts("");
}

static void owner(int s) {
	int fio = 1234, group = 1234, tty = 1234;
	int f = result(fcntl(s, F_GETOWN));
	int a = result(ioctl(s, FIOGETOWN, &fio));
	int b = result(ioctl(s, SIOCGPGRP, &group));
	int c = result(ioctl(s, TIOCGPGRP, &tty));
	printf("owner %d fio %d/%d socket %d/%d tty %d/%d\n",
	       normalized(f), a, normalized(fio), b, normalized(group), c, normalized(tty));
}

static void pair(int type, int s[2]) {
	if (socketpair(AF_UNIX, type, 0, s)) exit(1);
	for (int i = 0; i < 2; i++) if (fcntl(s[i], F_SETFL, O_NONBLOCK)) exit(2);
}

static void check(int type) {
	int s[2], me = getpid(), on = 1, off = 0;
	char buf[8];
	pair(type, s);
	int a = s[0], b = s[1], other = dup(a);
	if (other < 0) exit(3);
	owner(a);
	call("async", fcntl(a, F_SETFL, O_NONBLOCK | O_ASYNC));
	call("no owner", write(b, "a", 1));
	call("set owner", fcntl(other, F_SETOWN, me));
	owner(a);
	owner(b);
	printf("async flags %d %d %d\n", !!(fcntl(a, F_GETFL) & O_ASYNC),
	       !!(fcntl(other, F_GETFL) & O_ASYNC), !!(fcntl(b, F_GETFL) & O_ASYNC));
	call("incoming", write(b, "bc", 2));
	call("peek", recv(a, buf, 1, MSG_PEEK));
	call("read", read(a, buf, 1));
	call("drain", read(other, buf, sizeof buf));
	call("empty", read(a, buf, 1));
	call("outgoing", write(a, "abc", 3));
	call("peer peek", recv(b, buf, 1, MSG_PEEK));
	call("peer read", read(b, buf, 1));
	call("peer drain", read(b, buf, sizeof buf));
	call("peer empty", read(b, buf, 1));
	call("incoming zero", write(b, "", 0));
	call("read zero", read(a, buf, 0));
	call("drain zero", read(a, buf, 1));
	call("outgoing zero", write(a, "", 0));
	call("peer read zero", read(b, buf, 0));
	call("peer drain zero", read(b, buf, 1));
	call("disable", ioctl(other, FIOASYNC, &off));
	printf("async off %d\n", !!(fcntl(a, F_GETFL) & O_ASYNC));
	call("disabled write", write(b, "d", 1));
	call("disabled read", read(a, buf, 1));
	call("reset", fcntl(a, F_SETOWN, 0));
	owner(other);
	call("fio owner", ioctl(other, FIOSETOWN, &me));
	owner(a);
	call("clear group", ioctl(a, SIOCSPGRP, &off));
	owner(other);
	call("set group", ioctl(other, SIOCSPGRP, &me));
	owner(a);
	call("enable", ioctl(a, FIOASYNC, &on));
	printf("async on %d\n", !!(fcntl(other, F_GETFL) & O_ASYNC));
	call("close dup", close(other));
	call("enabled write", write(b, "d", 1));
	call("enabled read", read(a, buf, 1));
	call("close peer", close(b));
	call("after close", read(a, buf, 1));
	call("close self", close(a));
}

static void shutdowns(int type, int side, int how) {
	int s[2];
	pair(type, s);
	if (fcntl(s[0], F_SETOWN, getpid()) || fcntl(s[0], F_SETFL, O_ASYNC | O_NONBLOCK)) exit(4);
	printf("side %d how %d\n", side, how);
	if (how >= 0) call("shutdown", shutdown(s[side], how));
	call("first close", close(s[side]));
	call("last close", close(s[!side]));
}

int main(void) {
	struct sigaction action = {.sa_sigaction = caught, .sa_flags = SA_SIGINFO | SA_RESTART};
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGIO, &action, NULL)) return 5;
	for (int i = 0; i < 2; i++) {
		int type = i ? SOCK_DGRAM : SOCK_STREAM;
		puts(i ? "dgram" : "stream");
		check(type);
		for (int side = 0; side < 2; side++)
			for (int how = -1; how <= SHUT_RDWR; how++) shutdowns(type, side, how);
	}
	return 0;
}
