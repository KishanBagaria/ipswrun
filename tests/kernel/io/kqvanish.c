// Asking to be told that what is watched goes (EV_VANISHED) is refused (EINVAL) unless the change
// adds the note as libdispatch does (EV_ADD with EV_DISPATCH and EV_UDATA_SPECIFIC), of every
// filter, on a kqueue of the program's own and on a workloop: a delete, an enable, an add without
// both of the others. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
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

static const struct timespec at_once = {0, 0};

// change makes one change and says what the kernel answered for it.
static const char *change(int kq, uint64_t workloop, uint64_t ident, int filter, int flags, unsigned fflags, int64_t data) {
	static char text[8][40];
	static int next;
	char *t = text[next++ % 8];
	int n;
	int64_t answer;
	if (workloop) {
		struct event c = {.ident = ident, .filter = filter, .flags = flags, .qos = 0x800, .udata = 0x5150, .fflags = fflags, .data = data}, out;
		memset(&out, 0, sizeof out);
		n = kevent_id(workloop, &c, 1, &out, 1, NULL, NULL, 0x403);
		answer = n > 0 ? out.data : 0;
	} else {
		struct kevent64_s c, out;
		memset(&out, 0, sizeof out);
		EV_SET64(&c, ident, filter, flags | EV_RECEIPT, fflags, data, 0x5150, 0, 0);
		n = kevent64(kq, &c, 1, &out, 1, 0, &at_once);
		answer = n > 0 && (out.flags & EV_ERROR) ? out.data : -1;
	}
	if (n < 0)
		snprintf(t, 40, "-1 (%s)", strerror(errno));
	else if (answer < 0)
		snprintf(t, 40, "not an answer");
	else
		snprintf(t, 40, "%s", answer == 0 ? "0" : strerror((int)answer));
	return t;
}

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGUSR1, SIG_IGN);
	int fd = open("/", O_RDONLY);
	mach_port_t port;
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
	const int d2 = EV_DISPATCH | EV_UDATA_SPECIFIC;
	struct {
		const char *name;
		int filter;
		uint64_t ident;
		unsigned fflags;
		int64_t data;
	} filters[] = {
	    {"EVFILT_USER", EVFILT_USER, 7, 0, 0},
	    {"EVFILT_TIMER", EVFILT_TIMER, 7, 0, 60000},
	    {"EVFILT_SIGNAL", EVFILT_SIGNAL, SIGUSR1, 0, 0},
	    {"EVFILT_VNODE", EVFILT_VNODE, (uint64_t)fd, NOTE_WRITE, 0},
	    {"EVFILT_MACHPORT", EVFILT_MACHPORT, port, 0, 0},
	};
	struct {
		const char *name;
		int flags;
	} asks[] = {
	    {"added alone", EV_ADD | EV_VANISHED},
	    {"added with EV_DISPATCH", EV_ADD | EV_DISPATCH | EV_VANISHED},
	    {"added with EV_UDATA_SPECIFIC", EV_ADD | EV_UDATA_SPECIFIC | EV_VANISHED},
	    {"added as libdispatch does", EV_ADD | d2 | EV_VANISHED},
	    {"enabled", EV_ENABLE | d2 | EV_VANISHED},
	    {"disabled", EV_DISABLE | d2 | EV_VANISHED},
	    {"taken away", EV_DELETE | d2 | EV_VANISHED},
	    {"added and taken away", EV_ADD | EV_DELETE | d2 | EV_VANISHED},
	};
	uint64_t workloop = 0x53000;
	for (int on = 0; on < 2; on++) {
		printf("%s:\n", on ? "on a workloop" : "on a kqueue");
		for (size_t f = 0; f < sizeof filters / sizeof *filters; f++) {
			int kq = kqueue();
			uint64_t wl = on ? workloop++ : 0;
			printf("  %s:", filters[f].name);
			for (size_t a = 0; a < sizeof asks / sizeof *asks; a++)
				printf("%s %s %s", a ? ";" : "", asks[a].name, change(kq, wl, filters[f].ident, filters[f].filter, asks[a].flags, filters[f].fflags, filters[f].data));
			// What was added is taken away, for the workloop to hold nothing.
			change(kq, wl, filters[f].ident, filters[f].filter, EV_DELETE | EV_ENABLE | d2, 0, 0);
			change(kq, wl, filters[f].ident, filters[f].filter, EV_DELETE, 0, 0);
			printf("\n");
			close(kq);
		}
	}
	return 0;
}
