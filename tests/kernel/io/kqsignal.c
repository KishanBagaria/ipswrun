// A kqueue told of signals (EVFILT_SIGNAL): which signals may be watched, how many came since
// it was last asked, that the watch counts a signal the process ignores and one that is caught
// as well, what a watch that is off keeps, and the watch that is told once or must be set on
// again. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <unistd.h>

static int kq;
static const struct timespec at_once = {0, 0};

static const char *change(uintptr_t ident, int flags) {
	static char text[4][48];
	static int next;
	char *t = text[next++ % 4];
	struct kevent c;
	EV_SET(&c, ident, EVFILT_SIGNAL, flags, 0, 0, NULL);
	int n = kevent(kq, &c, 1, NULL, 0, NULL);
	if (n < 0)
		snprintf(t, 48, "-1 (%s)", strerror(errno));
	else
		snprintf(t, 48, "%d", n);
	return t;
}

static void events(const char *what) {
	struct kevent e[4];
	memset(e, 0, sizeof e);
	int n = kevent(kq, NULL, 0, e, 4, &at_once);
	printf("%s: %d", what, n);
	if (n < 0)
		printf(" (%s)", strerror(errno));
	for (int i = 0; i < n; i++)
		printf("; signal %lu flags %#x fflags %#x data %ld", (unsigned long)e[i].ident, e[i].flags, e[i].fflags, (long)e[i].data);
	printf("\n");
}

static volatile sig_atomic_t caught;
static void catch(int sig) { caught++; }

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	kq = kqueue();

	// Which may be watched.
	printf("watch signal 0: %s\n", change(0, EV_ADD));
	printf("watch signal 32: %s\n", change(32, EV_ADD));
	printf("watch SIGKILL: %s\n", change(SIGKILL, EV_ADD));
	printf("watch signal -1: %s\n", change((uintptr_t)-1, EV_ADD));
	printf("take away one not watched: %s\n", change(SIGUSR2, EV_DELETE));
	events("nothing sent");

	// One that is ignored is counted, and so often as it came.
	signal(SIGUSR1, SIG_IGN);
	printf("watch SIGUSR1: %s\n", change(SIGUSR1, EV_ADD));
	kill(getpid(), SIGUSR1);
	kill(getpid(), SIGUSR1);
	kill(getpid(), SIGUSR1);
	events("three sent, ignored");
	events("asked again");

	// One sent to a thread alone.
	pthread_kill(pthread_self(), SIGUSR1);
	events("one sent to this thread");

	// One that is caught is counted too, and the handler runs.
	signal(SIGUSR1, catch);
	kill(getpid(), SIGUSR1);
	printf("caught %d\n", (int)caught);
	events("one sent, caught");

	// One that is blocked.
	sigset_t set, old;
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	sigprocmask(SIG_BLOCK, &set, &old);
	kill(getpid(), SIGUSR1);
	events("one sent, blocked");
	sigprocmask(SIG_SETMASK, &old, NULL);
	printf("caught %d after it was let through\n", (int)caught);
	events("after it was let through");

	// SIGPIPE from a write to a pipe nobody reads, ignored.
	signal(SIGPIPE, SIG_IGN);
	printf("watch SIGPIPE: %s\n", change(SIGPIPE, EV_ADD));
	int p[2];
	pipe(p);
	close(p[0]);
	long w = write(p[1], "x", 1);
	printf("write to a pipe nobody reads: %ld (%s)\n", w, strerror(errno));
	events("SIGPIPE ignored");

	// A watch that is off keeps what came.
	signal(SIGUSR1, SIG_IGN);
	printf("off: %s\n", change(SIGUSR1, EV_DISABLE));
	kill(getpid(), SIGUSR1);
	kill(getpid(), SIGUSR1);
	events("two sent while off");
	printf("on: %s\n", change(SIGUSR1, EV_ENABLE));
	events("on again");

	// Told once, and to be set on again.
	printf("watch SIGUSR2 once: %s\n", change(SIGUSR2, EV_ADD | EV_ONESHOT));
	signal(SIGUSR2, SIG_IGN);
	kill(getpid(), SIGUSR2);
	events("SIGUSR2 once");
	kill(getpid(), SIGUSR2);
	events("SIGUSR2 again");
	printf("take it away: %s\n", change(SIGUSR2, EV_DELETE));
	printf("watch SIGUSR2 to be set on again: %s\n", change(SIGUSR2, EV_ADD | EV_DISPATCH));
	kill(getpid(), SIGUSR2);
	events("SIGUSR2 told");
	kill(getpid(), SIGUSR2);
	events("SIGUSR2 not set on");
	printf("set on: %s\n", change(SIGUSR2, EV_ENABLE | EV_DISPATCH));
	events("SIGUSR2 set on");

	// A watch that was taken away says nothing more.
	printf("take SIGUSR1 away: %s\n", change(SIGUSR1, EV_DELETE));
	kill(getpid(), SIGUSR1);
	events("after it was taken away");
	return 0;
}
