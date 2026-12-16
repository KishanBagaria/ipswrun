// kqdefer's rule, for the other events libdispatch registers so (EV_DISPATCH and EV_UDATA_SPECIFIC):
// a timer (EVFILT_TIMER), a signal (EVFILT_SIGNAL) and another process's end (EVFILT_PROC) on a
// kqueue, handed out and taken away; and each of those, an event of the program's own
// (EVFILT_USER) and a port (EVFILT_MACHPORT) on a workloop, as libdispatch keeps them, disabled and
// taken away. Nothing on the workloop happens, for no thread is there to be given it.
// Taking away one that is not there is ENOENT, on the workloop too. It prints the same natively on a
// Mac as under ipswrun.
#include <errno.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <sys/wait.h>
#include <unistd.h>

struct event { // struct kevent_qos_s, which no SDK has
	uint64_t ident;
	int16_t filter;
	uint16_t flags;
	int32_t qos;
	uint64_t udata;
	uint32_t fflags, xflags;
	int64_t data;
	uint64_t ext[4];
};
extern int kevent_id(uint64_t id, const struct event *changes, int nchanges, struct event *events, int nevents, void *out, size_t *available, unsigned int flags);

static int kq;
static uint64_t workloop; // 0: the kqueue
static const struct timespec at_once = {0, 0};
static int filter;
static uint64_t ident;
static unsigned fflags;
static int64_t data;
static const uint64_t udata = 0x5150;
static const int dispatch2 = EV_DISPATCH | EV_UDATA_SPECIFIC;

// change makes one change and says what the kernel answered for it: on the kqueue, every change is
// answered (EV_RECEIPT); on the workloop, only one refused is (KEVENT_FLAG_ERROR_EVENTS).
static const char *change(int flags) {
	static char text[4][40];
	static int next;
	char *t = text[next++ % 4];
	int n;
	int64_t answer = 0;
	if (workloop) {
		struct event c = {.ident = ident, .filter = filter, .flags = flags | EV_UDATA_SPECIFIC, .qos = 0x800, .udata = udata, .fflags = fflags, .data = data}, out;
		memset(&out, 0, sizeof out);
		n = kevent_id(workloop, &c, 1, &out, 1, NULL, NULL, 0x403); // a workloop's, answering only what is refused, at once
		if (n == 0) {
			snprintf(t, 40, "0");
			return t;
		}
		if (n > 0 && !(out.flags & EV_ERROR)) {
			snprintf(t, 40, "an event, not an answer");
			return t;
		}
		answer = out.data;
	} else {
		struct kevent64_s c, out;
		memset(&out, 0, sizeof out);
		EV_SET64(&c, ident, filter, flags | EV_UDATA_SPECIFIC | EV_RECEIPT, fflags, data, udata, 0, 0);
		n = kevent64(kq, &c, 1, &out, 1, 0, &at_once);
		if (n == 0) {
			snprintf(t, 40, "no answer");
			return t;
		}
		if (n > 0 && !(out.flags & EV_ERROR)) {
			snprintf(t, 40, "an event, not an answer");
			return t;
		}
		answer = out.data;
	}
	if (n < 0)
		snprintf(t, 40, "-1 (%s)", strerror(errno));
	else
		snprintf(t, 40, "%s", answer == 0 ? "0" : strerror((int)answer));
	return t;
}

// The process watched: a child that ends when told to, by its pipe closing.
static int ending = -1;
static pid_t child;

static void spawn(void) {
	int p[2];
	pipe(p);
	child = fork();
	if (child == 0) {
		char c;
		close(p[1]);
		read(p[0], &c, 1);
		_exit(0);
	}
	close(p[0]);
	ending = p[1];
	ident = (uint64_t)child;
}

static void reap(void) {
	if (ending >= 0)
		close(ending);
	ending = -1;
	waitpid(child, NULL, 0);
}

// happen makes the event happen, and waits until it has: the timer's time passes, the signal is
// sent, the child ends.
static void happen(void) {
	switch (filter) {
	case EVFILT_TIMER:
		usleep(30000);
		break;
	case EVFILT_SIGNAL:
		kill(getpid(), SIGUSR1);
		break;
	case EVFILT_PROC:
		if (ending >= 0)
			close(ending);
		ending = -1;
		usleep(300000);
		break;
	}
}

// count says how many events are there to be had, and has them.
static void count(const char *what) {
	struct kevent64_s e[4];
	printf("%s %d had", what, kevent64(kq, NULL, 0, e, 4, 0, &at_once));
}

static void say(const char *what, const char *answer) { printf("%s %s", what, answer); }

// On the kqueue: what kqdefer did for an event of the program's own and a port.
static void kqueue_round(const char *what, int kind, unsigned with, int64_t period) {
	filter = kind, fflags = with, data = period, workloop = 0;
	kq = kqueue();
	printf("%s:\n", what);

	if (filter == EVFILT_PROC)
		spawn();
	say("  handed out, then taken away: added", change(EV_ADD | dispatch2));
	happen();
	count(",");
	say("; taken away:", change(EV_DELETE));
	happen();
	count("; it happens again:");
	say("; taken away and enabled:", change(EV_DELETE | EV_ENABLE));
	say("; taken away again:", change(EV_DELETE));
	printf("\n");
	if (filter == EVFILT_PROC)
		reap(), spawn();

	say("  handed out, then enabled: added", change(EV_ADD | dispatch2));
	happen();
	count(",");
	say("; enabled:", change(EV_ENABLE));
	happen();
	count(",");
	say("; taken away:", change(EV_DELETE));
	say("; and enabled:", change(EV_DELETE | EV_ENABLE));
	printf("\n");
	if (filter == EVFILT_PROC)
		reap(), spawn();

	say("  happened and not yet handed out, then taken away: added", change(EV_ADD | dispatch2));
	happen();
	say("; taken away:", change(EV_DELETE));
	count(";");
	printf("\n");
	if (filter == EVFILT_PROC)
		reap(), spawn();

	if (filter == EVFILT_TIMER)
		data = 60000; // not before it is disabled
	say("  disabled by the program, never happened, then taken away: added", change(EV_ADD | dispatch2));
	say("; disabled", change(EV_DISABLE));
	say("; taken away:", change(EV_DELETE));
	say("; and enabled:", change(EV_DELETE | EV_ENABLE));
	printf("\n");
	data = period;

	say("  once only, handed out, then taken away: added", change(EV_ADD | EV_ONESHOT | dispatch2));
	happen();
	count(",");
	say("; taken away:", change(EV_DELETE | EV_ONESHOT | dispatch2));
	say("; and enabled:", change(EV_DELETE | EV_ENABLE | dispatch2));
	printf("\n");
	if (filter == EVFILT_PROC)
		reap();
	close(kq);
}

// On a workloop: disabled when it is registered, or after, and never happened.
static void workloop_round(const char *what, int kind, uint64_t which, unsigned with, int64_t period) {
	static uint64_t next = 0x52000;
	filter = kind, ident = which, fflags = with, data = period, workloop = next++;
	printf("%s:\n", what);
	say("  registered disabled, then taken away: added", change(EV_ADD | EV_DISABLE | dispatch2));
	say("; taken away:", change(EV_DELETE));
	say("; taken away and enabled:", change(EV_DELETE | EV_ENABLE));
	say("; taken away again:", change(EV_DELETE));
	printf("\n");
	say("  disabled after, then taken away: added", change(EV_ADD | dispatch2));
	say("; disabled", change(EV_DISABLE));
	say("; taken away:", change(EV_DELETE | EV_ONESHOT | dispatch2));
	say("; and enabled:", change(EV_DELETE | EV_ENABLE | dispatch2));
	printf("\n");
	say("  enabled, then taken away: added", change(EV_ADD | dispatch2));
	say("; taken away:", change(EV_DELETE));
	say("; taken away again:", change(EV_DELETE));
	printf("\n");
}

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGUSR1, SIG_IGN); // what a signal's watch sees comes all the same
	ident = 7;
	kqueue_round("a timer of a thousandth of a second (EVFILT_TIMER)", EVFILT_TIMER, 0, 1);
	ident = SIGUSR1;
	kqueue_round("a signal (EVFILT_SIGNAL)", EVFILT_SIGNAL, 0, 0);
	kqueue_round("another process's end (EVFILT_PROC)", EVFILT_PROC, NOTE_EXIT, 0);

	printf("on a workloop:\n");
	workloop_round("an event of the program's own (EVFILT_USER)", EVFILT_USER, 7, 0, 0);
	workloop_round("a timer of a minute (EVFILT_TIMER)", EVFILT_TIMER, 7, 0, 60000);
	workloop_round("a signal (EVFILT_SIGNAL)", EVFILT_SIGNAL, SIGUSR1, 0, 0);
	spawn();
	workloop_round("another process's end (EVFILT_PROC)", EVFILT_PROC, ident, NOTE_EXIT, 0);
	reap();
	mach_port_t port;
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
	workloop_round("a port (EVFILT_MACHPORT)", EVFILT_MACHPORT, port, 0, 0);
	return 0;
}
