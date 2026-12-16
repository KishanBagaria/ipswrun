// A kqueue's event that is disabled once it has happened and is known by what it was registered
// with (EV_DISPATCH and EV_UDATA_SPECIFIC, as libdispatch registers every event of its own):
// taken away while it is disabled (it happened and was handed out, or was disabled), it is not
// taken away at once but said to be on its way (EINPROGRESS), and goes once it is taken away
// and enabled together; taken away before it is handed out, or registered otherwise, it goes at
// once. libdispatch counts on it not to free what an event handed out to a thread still names.
// For an event of the program's own (EVFILT_USER) and of a port with a message (EVFILT_MACHPORT).
// It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <unistd.h>

static int kq;
static const struct timespec at_once = {0, 0};
static mach_port_t port;
static int filter;
static const uint64_t udata = 0x5150;

// change makes one change and says what the kernel answered for it (EV_RECEIPT). One of an event
// known by its udata says so (EV_UDATA_SPECIFIC) each time, as libdispatch does, or it is not found.
static const char *change(int flags, unsigned fflags, uint64_t with) {
	static char text[4][40];
	static int next;
	char *t = text[next++ % 4];
	struct kevent64_s c, out;
	memset(&out, 0, sizeof out);
	uint64_t ident = filter == EVFILT_USER ? 7 : port;
	if (with)
		flags |= EV_UDATA_SPECIFIC;
	EV_SET64(&c, ident, filter, flags | EV_RECEIPT, fflags, 0, with, 0, 0);
	int n = kevent64(kq, &c, 1, &out, 1, 0, &at_once);
	if (n < 0)
		snprintf(t, 40, "-1 (%s)", strerror(errno));
	else if (n == 0)
		snprintf(t, 40, "no answer");
	else if (!(out.flags & EV_ERROR))
		snprintf(t, 40, "an event, not an answer");
	else
		snprintf(t, 40, "%s", out.data == 0 ? "0" : strerror((int)out.data));
	return t;
}

// happened says how many events are there to be had, and has them.
static int happened(void) {
	struct kevent64_s e[4];
	int n = kevent64(kq, NULL, 0, e, 4, 0, &at_once);
	if (filter == EVFILT_MACHPORT && n > 0) { // the message stays: what is watched is the port
		struct {
			mach_msg_header_t h;
			char body[64];
			mach_msg_trailer_t t;
		} m;
		mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, port, 0, 0);
	}
	return n;
}

// happen makes the event happen: the program's own triggered, as it was registered, or a message
// sent to the port.
static void happen(uint64_t with) {
	if (filter == EVFILT_USER) {
		change(0, NOTE_TRIGGER, with);
		return;
	}
	mach_msg_header_t h = {MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0), sizeof h, port, MACH_PORT_NULL, 0, 1};
	mach_msg(&h, MACH_SEND_MSG, sizeof h, 0, 0, 0, 0);
}

// drain takes whatever messages are left on the port, for a case to start with none.
static void drain(void) {
	struct {
		mach_msg_header_t h;
		char body[64];
		mach_msg_trailer_t t;
	} m;
	while (mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, port, 0, 0) == MACH_MSG_SUCCESS)
		;
}

// Each step is said as it is done, in order.
static void say(const char *what, const char *answer) { printf("%s %s", what, answer); }
static void count(const char *what) { printf("%s %d had", what, happened()); }

static void round_of(const char *what) {
	const int dispatch2 = EV_DISPATCH | EV_UDATA_SPECIFIC;
	kq = kqueue();
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
	printf("%s:\n", what);

	say("  handed out, then taken away: added", change(EV_ADD | dispatch2, 0, udata));
	happen(udata);
	count(",");
	say("; taken away:", change(EV_DELETE, 0, udata));
	happen(udata);
	count("; it happens again:");
	say("; enabled:", change(EV_ENABLE, 0, udata));
	count(",");
	say("; taken away and enabled:", change(EV_DELETE | EV_ENABLE, 0, udata));
	say("; taken away again:", change(EV_DELETE, 0, udata));
	printf("\n");

	say("  handed out, then taken away with the flags libdispatch gives: added", change(EV_ADD | dispatch2, 0, udata));
	happen(udata);
	count(",");
	say("; taken away:", change(EV_DELETE | EV_ONESHOT | dispatch2, 0, udata));
	say("; and enabled:", change(EV_DELETE | EV_ENABLE | dispatch2, 0, udata));
	printf("\n");

	say("  handed out, then taken away and enabled together: added", change(EV_ADD | dispatch2, 0, udata));
	happen(udata);
	count(",");
	say(";", change(EV_DELETE | EV_ENABLE, 0, udata));
	say("; taken away again:", change(EV_DELETE, 0, udata));
	printf("\n");

	say("  happened and not yet handed out, then taken away: added", change(EV_ADD | dispatch2, 0, udata));
	happen(udata);
	say("; taken away:", change(EV_DELETE, 0, udata));
	count(";");
	printf("\n");

	say("  disabled by the program, never happened, then taken away: added", change(EV_ADD | dispatch2, 0, udata));
	say("; disabled", change(EV_DISABLE, 0, udata));
	say("; taken away:", change(EV_DELETE, 0, udata));
	say("; and enabled:", change(EV_DELETE | EV_ENABLE, 0, udata));
	printf("\n");

	say("  with EV_DISPATCH alone, handed out, then taken away: added", change(EV_ADD | EV_DISPATCH, 0, 0));
	happen(0);
	count(",");
	say("; taken away:", change(EV_DELETE, 0, 0));
	printf("\n");

	say("  with EV_UDATA_SPECIFIC alone, handed out, then taken away: added", change(EV_ADD | EV_UDATA_SPECIFIC | EV_CLEAR, 0, udata));
	happen(udata);
	count(",");
	say("; taken away:", change(EV_DELETE, 0, udata));
	printf("\n");

	// Once only (EV_ONESHOT) as well, as libdispatch registers a port a reply is to come to.
	drain();
	say("  once only, handed out, then taken away: added", change(EV_ADD | EV_ONESHOT | dispatch2, 0, udata));
	happen(udata);
	count(",");
	say("; taken away:", change(EV_DELETE | EV_ONESHOT | dispatch2, 0, udata));
	happen(udata);
	count("; it happens again:");
	say("; taken away and enabled:", change(EV_DELETE | EV_ENABLE | dispatch2, 0, udata));
	say("; taken away again:", change(EV_DELETE | dispatch2, 0, udata));
	printf("\n");

	drain();
	say("  once only, handed out, then enabled: added", change(EV_ADD | EV_ONESHOT | dispatch2, 0, udata));
	happen(udata);
	count(",");
	say("; enabled:", change(EV_ENABLE | dispatch2, 0, udata));
	happen(udata);
	count(",");
	say("; taken away and enabled:", change(EV_DELETE | EV_ENABLE | dispatch2, 0, udata));
	printf("\n");

	drain();
	say("  once only, happened and not yet handed out, then taken away: added", change(EV_ADD | EV_ONESHOT | dispatch2, 0, udata));
	happen(udata);
	say("; taken away:", change(EV_DELETE | EV_ONESHOT | dispatch2, 0, udata));
	count(";");
	printf("\n");

	drain();
	say("  with EV_ONESHOT alone, handed out, then taken away: added", change(EV_ADD | EV_ONESHOT, 0, 0));
	happen(0);
	count(",");
	say("; taken away:", change(EV_DELETE, 0, 0));
	printf("\n");
	close(kq);
	mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
}

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	filter = EVFILT_USER;
	round_of("an event of the program's own (EVFILT_USER)");
	filter = EVFILT_MACHPORT;
	round_of("a port with a message (EVFILT_MACHPORT)");
	return 0;
}
