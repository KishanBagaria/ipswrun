// XNU sonewconn copies the TCP listener's owner at connection time.
// accept synchronizes async state with the listener's current file flags.
// All connections stay on private IPv4 loopback and only this PID gets SIGIO.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t calls, code, sender, uid, status;
static sigset_t mask;

static void caught(int sig, siginfo_t *info, void *context) {
	if (calls++) return;
	code = info->si_code;
	sender = info->si_pid;
	uid = info->si_uid;
	status = info->si_status;
}

// Loopback packet processing (including ACKs) can follow the syscall.
// The first sleep can itself be interrupted by SIGIO.
static void show(const char *event, int details) {
	usleep(20000);
	usleep(20000);
	printf("%s %d", event, calls != 0);
	if (details && calls)
		printf(" code %d pid %s uid %s status %d", code,
		    sender == getpid() ? "self" : sender == 0 ? "zero" : "other",
		    uid == 0 ? "zero" : uid == getuid() ? "self" : "other", status);
	puts("");
	calls = 0;
}

static void arm(int fd, int on) {
	if (fcntl(fd, F_SETOWN, on ? getpid() : 0) || fcntl(fd, F_SETFL, on ? O_ASYNC : 0)) exit(2);
}

static void check(int mode) {
	struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t len = sizeof a;
	int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
	char b[2];
	printf("mode %d\n", mode);
	if (bind(l, (void *)&a, len) || getsockname(l, (void *)&a, &len)) exit(3);
	arm(l, mode & 1);
	if (listen(l, 2)) exit(4);
	show("listen", 1);
	arm(c, mode & 4);
	// A client-side SIGIO can interrupt blocking connect. Mask only
	// for this call and omit siginfo for the deferred notification.
	if (mode == 4 && sigprocmask(SIG_BLOCK, &mask, NULL)) exit(5);
	if (connect(c, (void *)&a, len) && errno != EINTR) exit(6);
	if (mode == 4 && sigprocmask(SIG_UNBLOCK, &mask, NULL)) exit(7);
	show("connect", mode != 4);
	if (getpeername(c, (void *)&a, &len)) exit(17);
	if (write(c, "a", 1) != 1) exit(8);
	show("queued write", 1);
	arm(l, mode & 2);
	int s = accept(l, NULL, NULL);
	if (s < 0) exit(9);
	printf("accepted owner %d async %d\n", fcntl(s, F_GETOWN) == getpid(), !!(fcntl(s, F_GETFL) & O_ASYNC));
	show("accept", 1);
	if (mode < 3) {
		arm(s, 0);
		arm(l, 0);
		close(l);
		close(s);
		close(c);
		return;
	}
	close(l);
	show("listener close", 1);
	if (read(s, b, 1) != 1) exit(10);
	if (write(c, "bc", 2) != 2) exit(11);
	if (read(s, b, 1) != 1 || read(s, b, 1) != 1) exit(12);
	show("write and drain", 1);
	if (write(s, "d", 1) != 1) exit(13);
	if (read(c, b, 1) != 1) exit(14);
	show("reply and read", 1);
	if (mode == 4) arm(c, 0);
	if (shutdown(c, SHUT_WR)) exit(15);
	if (read(s, b, 1) != 0) exit(16);
	show("shutdown and eof", 1);
	close(c);
	close(s);
	// Closing the server can wake it both locally and on the final ACK.
	show("close pair", 0);
}

// Bit 0 arms the listener at connect, bit 1 at accept, bit 2 the client.
int main(void) {
	struct sigaction sa = {.sa_sigaction = caught, .sa_flags = SA_SIGINFO | SA_RESTART};
	sigemptyset(&mask);
	sigaddset(&mask, SIGIO);
	if (sigaction(SIGIO, &sa, NULL)) return 1;
	check(1);
	check(2);
	check(4);
	check(3);
	return 0;
}
