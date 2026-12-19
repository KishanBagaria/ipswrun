// A thread's registration to wait for its turn on a workloop (NOTE_WL_SYNC_WAIT), and the wake
// that gives it (NOTE_WL_SYNC_WAKE), as libdispatch's dispatch_sync on a workloop has them: a
// wake may come before the wait, which then returns at once, and a registration taken away that
// there is not is refused (ENOENT) unless the change also adds it. libdispatch's drainer takes
// the registration of a thread it gives the workloop to away, and is told so when that thread
// has not asked yet. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>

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

enum { filterWorkloop = -17, syncWait = 4, syncWake = 8, endOwnership = 0x20 };

static uint64_t workloop = 0x61000;

// asked is what a workloop answers a change of a registration named ident.
static const char *asked(uint64_t ident, int flags, int fflags) {
	static char text[8][64];
	static int at;
	char *t = text[at++ % 8];
	struct event c = {.ident = ident, .filter = filterWorkloop, .flags = flags, .qos = 0x800, .fflags = fflags}, out;
	memset(&out, 0, sizeof out);
	int n = kevent_id(workloop, &c, 1, &out, 1, NULL, NULL, 0x403); // a workloop's, answering only what is refused, at once
	if (n < 0)
		snprintf(t, 64, "-1 (%s)", strerror(errno));
	else if (n == 0)
		snprintf(t, 64, "0");
	else
		snprintf(t, 64, "refused with flags %#x: %s", out.flags, strerror((int)out.data));
	return t;
}

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	struct event made = {.ident = 7, .filter = EVFILT_USER, .flags = EV_ADD, .qos = 0x800};
	if (kevent_id(workloop, &made, 1, NULL, 0, NULL, NULL, 0x403) != 0) {
		printf("no workloop: %s\n", strerror(errno));
		return 1;
	}
	uint64_t self = mach_thread_self();
	printf("taking away a registration there is not: %s\n", asked(self, EV_DELETE | EV_ENABLE, syncWake | endOwnership));
	printf("the same, with EV_ADD too: %s\n", asked(self, EV_ADD | EV_DELETE | EV_ENABLE, syncWake | endOwnership));
	printf("woken before it waits: %s\n", asked(self, EV_ADD | EV_DISABLE, syncWake));
	printf("then it waits: %s\n", asked(self, EV_ADD | EV_DISABLE, syncWait));
	printf("then its registration is taken away: %s\n", asked(self, EV_DELETE | EV_ENABLE, syncWake | endOwnership));
	printf("and taken away again: %s\n", asked(self, EV_DELETE | EV_ENABLE, syncWake | endOwnership));
	return 0;
}
