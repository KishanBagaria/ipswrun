// PTY open modes, overlapping replica close/open and session revocation.
// Each controlling terminal belongs to a new session in a child.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static int result(int n) { return n < 0 ? -errno : n; }

static int ready(int fd) {
	struct pollfd p = {fd, POLLIN|POLLOUT, 0};
	return poll(&p, 1, 0) < 0 ? -errno : p.revents;
}

static void finish(pid_t pid) {
	int status;
	if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status)) exit(1);
}

static int primary(char *name, int flags) {
	int m = open("/dev/ptmx", flags);
	if (m < 0) return -1;
	if (grantpt(m) || unlockpt(m) || !ptsname(m)) exit(2);
	strlcpy(name, ptsname(m), 128);
	return m;
}

static void mode(int access) {
	char name[128], buf[32];
	int m = primary(name, access|O_NOCTTY|O_NONBLOCK);
	printf("mode %d open %d", access, m < 0 ? -errno : 0);
	if (m < 0) { puts(""); return; }
	printf(" flags %d", fcntl(m, F_GETFL) & (O_ACCMODE|O_NONBLOCK));
	int s = open(name, O_RDWR|O_NOCTTY|O_NONBLOCK);
	if (s < 0) exit(3);
	struct termios t;
	if (tcgetattr(s, &t)) exit(4);
	cfmakeraw(&t);
	if (tcsetattr(s, TCSANOW, &t)) exit(5);
	if (write(s, "a", 1) != 1) exit(6);
	printf(" poll %x", ready(m));
	printf(" read %d", result(read(m, buf, sizeof buf)));
	printf(" write %d", result(write(m, "b", 1)));
	printf(" received %d\n", result(read(s, buf, sizeof buf)));
	close(m);
	close(s);
}

static void leader(void) {
	pid_t pid = fork();
	if (pid == 0) {
		if (setsid() < 0) _exit(7);
		char name[128];
		int m = primary(name, O_RDWR|O_NONBLOCK);
		if (m < 0) _exit(8);
		int own = open("/dev/tty", O_RDWR|O_NONBLOCK);
		printf("leader first own %d", own < 0 ? -errno : 0);
		if (own >= 0) close(own);
		printf(" take %d", result(ioctl(m, TIOCSCTTY, 0)));
		int s = open(name, O_RDWR|O_NONBLOCK);
		if (s < 0) _exit(9);
		printf(" foreground %d", tcgetpgrp(m) == getpid());
		own = open("/dev/tty", O_RDWR|O_NONBLOCK);
		printf(" own %d\n", own < 0 ? -errno : 0);
		_exit(0);
	}
	finish(pid);
}

static void revoked(void) {
	char name[128], buf[32];
	int m = primary(name, O_RDWR|O_NONBLOCK|O_NOCTTY);
	int s = open(name, O_RDWR|O_NONBLOCK|O_NOCTTY);
	if (m < 0 || s < 0) exit(10);
	pid_t pid = fork();
	if (pid == 0) {
		if (setsid() < 0 || ioctl(s, TIOCSCTTY, 0)) _exit(11);
		_exit(0);
	}
	finish(pid);
	struct stat st;
	struct termios t;
	printf("revoked fstat %d", result(fstat(s, &st)));
	printf(" poll %x read %d", ready(s), result(read(s, buf, sizeof buf)));
	printf(" write %d attr %d\n", result(write(s, "a", 1)), result(tcgetattr(s, &t)));
	printf("primary fstat %d", result(fstat(m, &st)));
	printf(" poll %x", ready(m));
	printf(" read %d", result(read(m, buf, sizeof buf)));
	printf(" write %d attr %d\n", result(write(m, "a", 1)), result(tcgetattr(m, &t)));
	int next = open(name, O_RDWR|O_NONBLOCK|O_NOCTTY);
	printf("reopen %d", next < 0 ? -errno : 0);
	if (next >= 0) {
		printf(" attr %d write %d", result(tcgetattr(next, &t)), result(write(next, "b", 1)));
		printf(" read %d old %d", result(read(m, buf, sizeof buf)), result(fstat(s, &st)));
		close(s);
		printf(" after %d", result(write(next, "c", 1)));
		close(m);
		close(next);
	} else {
		close(s);
		close(m);
	}
	puts("");
}

static void pending(int flags, int drain) {
	char name[128], buf[32];
	int m = primary(name, O_RDWR|O_NONBLOCK|O_NOCTTY);
	int s = open(name, O_RDWR|O_NOCTTY);
	int sync[2];
	if (m < 0 || s < 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, sync)) exit(12);
	struct winsize w = {10, 20, 0, 0};
	if (ioctl(s, TIOCSWINSZ, &w)) exit(13);
	pid_t pid = fork();
	if (pid == 0) {
		close(m);
		close(sync[1]);
		if (read(sync[0], buf, 1) != 1 || write(s, "old", 3) != 3 ||
		    write(sync[0], "!", 1) != 1) _exit(14);
		close(s);
		_exit(0);
	}
	close(s);
	close(sync[0]);
	if (write(sync[1], "!", 1) != 1 || read(sync[1], buf, 1) != 1) exit(15);
	usleep(100000);
	printf("pending %s %s poll %x", flags & O_NONBLOCK ? "nonblock" : "blocking", drain ? "drain" : "timeout", ready(m));
	printf(" type %d", result(write(m, "x", 1)));
	pid_t reader = 0;
	if (drain) {
		reader = fork();
		if (reader == 0) {
			usleep(50000);
			_exit(read(m, buf, sizeof buf) == 4 && !memcmp(buf, "oldx", 4) ? 0 : 17);
		}
	}
	uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
	int next = open(name, O_RDWR|O_NOCTTY|flags);
	printf(" open %d", next < 0 ? -errno : 0);
	printf(" waited %d", clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start > 200000000);
	if (next >= 0) {
		if (ioctl(next, TIOCGWINSZ, &w)) exit(16);
		printf(" cloexec %d rows %d old %d", fcntl(next, F_GETFD) & FD_CLOEXEC, w.ws_row, result(read(m, buf, sizeof buf)));
		printf(" write %d", result(write(next, "z", 1)));
		printf(" new %d", result(read(m, buf, sizeof buf)));
		close(next);
	}
	puts("");
	finish(pid);
	if (reader) finish(reader);
	close(m);
	close(sync[1]);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	signal(SIGHUP, SIG_IGN);
	mode(O_RDONLY);
	mode(O_WRONLY);
	mode(O_RDWR);
	leader();
	revoked();
	pending(O_NONBLOCK, 0);
	pending(0, 0);
	pending(O_NONBLOCK|O_CLOEXEC, 1);
	return 0;
}
