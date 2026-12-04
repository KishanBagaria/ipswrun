// A kqueue told of Mach messages (EVFILT_MACHPORT): which rights may be watched, what it says
// of a port with a message and of a set of ports, and the message received with the event
// (MACH_RCV_MSG) into room that holds it and room that does not. It prints the same natively
// on a Mac as under ipswrun; the names of ports differ from run to run and are not printed.
#include <errno.h>
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <unistd.h>

static int kq;
static const struct timespec at_once = {0, 0};
static mach_port_t port, other, set;

static const char *name(uint64_t n) {
	return n == 0 ? "none" : n == port ? "the port" : n == other ? "the other" : n == set ? "the set" : "another";
}

static const char *change(mach_port_t ident, int flags, unsigned fflags, void *room, size_t size) {
	static char text[4][48];
	static int next;
	char *t = text[next++ % 4];
	struct kevent64_s c;
	EV_SET64(&c, ident, EVFILT_MACHPORT, flags, fflags, 0, 0, (uint64_t)(uintptr_t)room, size);
	int n = kevent64(kq, &c, 1, NULL, 0, 0, NULL);
	if (n < 0)
		snprintf(t, 48, "-1 (%s)", strerror(errno));
	else
		snprintf(t, 48, "%d", n);
	return t;
}

static void events(const char *what) {
	struct kevent64_s e[4];
	memset(e, 0, sizeof e);
	int n = kevent64(kq, NULL, 0, e, 4, 0, &at_once);
	printf("%s: %d", what, n);
	if (n < 0)
		printf(" (%s)", strerror(errno));
	for (int i = 0; i < n; i++)
		printf("; ident %s flags %#x fflags %#x data %s, a message at %s of %llu bytes", name(e[i].ident), e[i].flags, e[i].fflags, name(e[i].data),
			e[i].ext[0] ? "the room" : "nowhere", e[i].ext[1]);
	printf("\n");
}

static void send(mach_port_t to, int id, int body) {
	struct {
		mach_msg_header_t h;
		char body[64];
	} m = {{MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0), sizeof m.h + body, to, MACH_PORT_NULL, 0, id}};
	memset(m.body, 'x', sizeof m.body);
	printf("a message of %d bytes sent: %#x\n", (int)sizeof m.h + body, mach_msg(&m.h, MACH_SEND_MSG, sizeof m.h + body, 0, 0, 0, 0));
}

static void receive(mach_port_t from) {
	struct {
		mach_msg_header_t h;
		char body[128];
	} m;
	memset(&m, 0, sizeof m);
	kern_return_t r = mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, from, 0, 0);
	printf("received: %#x, id %d, %u bytes\n", r, m.h.msgh_id, m.h.msgh_size);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	kq = kqueue();
	mach_port_t self = mach_task_self(), sendonly = MACH_PORT_NULL;
	mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &port);
	mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &other);
	mach_port_allocate(self, MACH_PORT_RIGHT_PORT_SET, &set);

	// Which rights may be watched.
	printf("watch no port: %s\n", change(MACH_PORT_NULL, EV_ADD, 0, NULL, 0));
	printf("watch a name that is none: %s\n", change(0x7fffff03, EV_ADD, 0, NULL, 0));
	printf("watch a right to send only: %s\n", change(mach_host_self(), EV_ADD, 0, NULL, 0));
	printf("watch a port: %s\n", change(port, EV_ADD, 0, NULL, 0));
	events("nothing sent");

	// A message waiting, told until it is received.
	send(port, 100, 8);
	events("one waits");
	events("asked again");
	receive(port);
	events("after it was received");
	printf("take it away: %s\n", change(port, EV_DELETE, 0, NULL, 0));
	printf("take it away again: %s\n", change(port, EV_DELETE, 0, NULL, 0));

	// A set of ports: the event says which of them has the message.
	mach_port_move_member(self, port, set);
	mach_port_move_member(self, other, set);
	printf("watch a set: %s\n", change(set, EV_ADD, 0, NULL, 0));
	send(other, 200, 16);
	events("one of the set has a message");
	receive(set);
	events("after it was received");
	printf("take the set away: %s\n", change(set, EV_DELETE, 0, NULL, 0));
	mach_port_move_member(self, port, MACH_PORT_NULL);
	mach_port_move_member(self, other, MACH_PORT_NULL);

	// The message received with the event.
	static char room[256];
	printf("watch the port, receiving into room for 256 bytes: %s\n", change(port, EV_ADD, MACH_RCV_MSG, room, sizeof room));
	send(port, 300, 32);
	events("received with the event");
	printf("the message in the room: id %d, %u bytes\n", ((mach_msg_header_t *)room)->msgh_id, ((mach_msg_header_t *)room)->msgh_size);
	events("nothing more");
	printf("take it away: %s\n", change(port, EV_DELETE, 0, NULL, 0));

	// Room that does not hold it.
	printf("watch the port, receiving into room for 32 bytes: %s\n", change(port, EV_ADD, MACH_RCV_MSG, room, 32));
	send(port, 400, 64);
	events("too long for the room");
	receive(port);
	printf("take it away: %s\n", change(port, EV_DELETE, 0, NULL, 0));

	// The same, asked to leave a message that is too long where it is (MACH_RCV_LARGE), and
	// asked which port has it (MACH_RCV_LARGE_IDENTITY).
	printf("watch the port, leaving what is too long: %s\n", change(port, EV_ADD, MACH_RCV_MSG | MACH_RCV_LARGE, room, 32));
	send(port, 500, 64);
	events("too long, and left");
	receive(port);
	printf("take it away: %s\n", change(port, EV_DELETE, 0, NULL, 0));
	printf("watch the port, to be told which has it: %s\n", change(port, EV_ADD, MACH_RCV_MSG | MACH_RCV_LARGE | MACH_RCV_LARGE_IDENTITY, room, 32));
	send(port, 600, 64);
	events("too long, left, and whose");
	receive(port);
	printf("take it away: %s\n", change(port, EV_DELETE, 0, NULL, 0));

	// No room at all.
	printf("watch the port, receiving into no room: %s\n", change(port, EV_ADD, MACH_RCV_MSG, NULL, 0));
	send(port, 700, 8);
	events("no room");
	receive(port);
	printf("take it away: %s\n", change(port, EV_DELETE, 0, NULL, 0));

	// The port taken away while it is watched.
	printf("watch the other: %s\n", change(other, EV_ADD, 0, NULL, 0));
	mach_port_mod_refs(self, other, MACH_PORT_RIGHT_RECEIVE, -1);
	events("its right to receive given up");
	(void)sendonly;
	return 0;
}
