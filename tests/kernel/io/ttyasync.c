// XNU tty.c: FIOASYNC controls TS_ASYNC on the terminal. Only the
// foreground group sees SIGIO from ttwakeup. Run in a private session.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static volatile sig_atomic_t count, sender, uid, code, status;

static void caught(int sig, siginfo_t *info, void *context) {
	count++;
	sender = info->si_pid;
	uid = info->si_uid;
	code = info->si_code;
	status = info->si_status;
}

static int result(int r) { return r < 0 ? -errno : r; }

static void report(const char *name, int r) {
	printf("%s %d io %d", name, result(r), count);
	if (count) printf(" pid %s uid %s code %d status %d", sender == getpid() ? "self" : sender ? "other" : "zero",
	                  uid == getuid() ? "self" : uid ? "other" : "zero", code, status);
	puts("");
	count = 0;
}

static void owner(const char *name, int fd) {
	int me = getpid(), group = -me, out = 77;
	errno = 0;
	int got = fcntl(fd, F_GETOWN);
	printf("%s get %d/%d", name, got == -me ? -1 : got, errno);
	int r = result(ioctl(fd, FIOGETOWN, &out));
	printf(" fio %d/%d", r, out);
	printf(" self %d", result(fcntl(fd, F_SETOWN, me)));
	printf(" group %d", result(ioctl(fd, FIOSETOWN, &group)));
	printf(" zero %d\n", result(fcntl(fd, F_SETOWN, 0)));
}

static int enabled(int fd) { return !!(fcntl(fd, F_GETFL) & O_ASYNC); }

static int run(int primaryClose) {
	if (setsid() < 0) return 2;
	struct sigaction action = {.sa_sigaction = caught, .sa_flags = SA_SIGINFO};
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGIO, &action, NULL) || signal(SIGHUP, SIG_IGN) == SIG_ERR) return 3;
	int m = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK);
	if (m < 0 || grantpt(m) || unlockpt(m)) return 4;
	if (primaryClose) {
		int s = open(ptsname(m), O_RDWR | O_NONBLOCK | O_ASYNC);
		if (s < 0 || tcgetpgrp(s) != getpid()) return 9;
		printf("open async %d\n", enabled(s));
		report("open input", write(m, "\n", 1));
		int own = open("/dev/tty", O_RDWR | O_NONBLOCK);
		if (own < 0) return 10;
		owner("own", own);
		report("own async", fcntl(own, F_SETFL, O_ASYNC | O_NONBLOCK));
		report("own input", write(m, "\n", 1));
		report("close primary", close(m));
		return 0;
	}
	owner("primary", m);
	int on = 1, off = 0;
	report("primary async", ioctl(m, FIOASYNC, &on));
	int s = open(ptsname(m), O_RDWR | O_NOCTTY | O_NONBLOCK);
	if (s < 0) return 5;
	owner("no session", s);
	if (ioctl(s, TIOCSCTTY, 0) || tcgetpgrp(s) != getpid()) return 6;
	owner("controller", m);
	owner("replica", s);
	char buf[32];
	report("partial", write(m, "x", 1));
	report("newline", write(m, "\n", 1));
	report("read", read(s, buf, sizeof buf));
	report("output", write(s, "y", 1));
	report("disable other", fcntl(s, F_SETFL, O_NONBLOCK));
	printf("flags %d %d\n", enabled(m), enabled(s));
	report("disabled", write(m, "\n", 1));
	int d = dup(s);
	if (d < 0) return 7;
	report("dup async", fcntl(d, F_SETFL, O_ASYNC | O_NONBLOCK));
	printf("flags %d %d %d\n", enabled(m), enabled(s), enabled(d));
	report("close dup", close(d));
	report("eof", write(m, "\004", 1));
	report("flush output", tcflush(s, TCOFLUSH));
	report("flush input", tcflush(s, TCIFLUSH));
	struct termios term;
	if (tcgetattr(s, &term)) return 8;
	term.c_lflag &= ~(ICANON | ECHO);
	report("raw", tcsetattr(s, TCSANOW, &term));
	term.c_cc[VMIN] = 3;
	report("min", tcsetattr(s, TCSANOW, &term));
	report("below min", write(m, "a", 1));
	report("reach min", write(m, "bc", 2));
	report("raw read", read(s, buf, sizeof buf));
	report("unchanged", tcsetattr(s, TCSANOW, &term));
	report("flush", tcsetattr(s, TCSAFLUSH, &term));
	report("bad async", ioctl(s, FIOASYNC, NULL));
	report("bad set", ioctl(s, FIOSETOWN, NULL));
	report("bad get", ioctl(s, FIOGETOWN, NULL));
	report("bad group", ioctl(s, TIOCGPGRP, NULL));
	report("disable primary", ioctl(m, FIOASYNC, &off));
	printf("flags %d %d\n", enabled(m), enabled(s));
	report("disabled raw", write(m, "d", 1));
	report("enable replica", ioctl(s, FIOASYNC, &on));
	report("close replica", close(s));
	owner("after close", m);
	close(m);
	return 0;
}

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	for (int i = 0; i < 2; i++) {
		pid_t pid = fork();
		if (pid < 0) return 1;
		if (!pid) _exit(run(i));
		int result;
		if (waitpid(pid, &result, 0) != pid || !WIFEXITED(result)) return 1;
		if (WEXITSTATUS(result)) return WEXITSTATUS(result);
	}
	return 0;
}
