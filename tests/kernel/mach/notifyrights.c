// What does mach_port_request_notification answer for each right it can be given to be told
// on, and what is left of that right? A right to send once goes by the trap; any other is
// refused by the trap and asked of the kernel's Mach routine, which takes it in with the message.
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>

static mach_port_t task;

static mach_port_t receive(void) {
	mach_port_t name;
	if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &name)) exit(1);
	return name;
}

// told is the id of a notification waiting on events, or 0 of none.
static int told(mach_port_t events) {
	union {
		mach_msg_header_t h;
		unsigned char room[256];
	} msg;
	if (mach_msg(&msg.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof msg, events, 0, MACH_PORT_NULL)) return 0;
	return msg.h.msgh_id;
}

enum { null, dead, receiveOnly, receiveAndSend, portSet, deadName, kinds };
static const char *kindNames[] = {"null", "dead", "receive", "receive+send", "set", "dead-name"};

int main(void) {
	task = mach_task_self();
	const mach_msg_type_name_t hows[] = {
	    MACH_MSG_TYPE_MAKE_SEND, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MOVE_SEND,
	    MACH_MSG_TYPE_MOVE_RECEIVE, MACH_MSG_TYPE_MAKE_SEND_ONCE, MACH_MSG_TYPE_MOVE_SEND_ONCE};
	for (int kind = 0; kind < kinds; kind++) {
		for (unsigned i = 0; i < sizeof hows / sizeof *hows; i++) {
			mach_port_t target = receive(), right = MACH_PORT_NULL, events = receive(), previous = 0x1234;
			switch (kind) {
			case dead:
				right = MACH_PORT_DEAD;
				break;
			case receiveOnly:
				// One that tells events once it has had a right to send made and has none.
				right = receive();
				if (mach_port_request_notification(task, right, MACH_NOTIFY_NO_SENDERS, 1, events,
				                                   MACH_MSG_TYPE_MAKE_SEND_ONCE, &previous) || previous) exit(2);
				previous = 0x1234;
				break;
			case receiveAndSend:
				right = receive();
				if (mach_port_insert_right(task, right, right, MACH_MSG_TYPE_MAKE_SEND)) exit(3);
				break;
			case portSet:
				if (mach_port_allocate(task, MACH_PORT_RIGHT_PORT_SET, &right)) exit(4);
				break;
			case deadName:
				right = receive();
				if (mach_port_insert_right(task, right, right, MACH_MSG_TYPE_MAKE_SEND) ||
				    mach_port_mod_refs(task, right, MACH_PORT_RIGHT_RECEIVE, -1)) exit(5);
				break;
			}
			kern_return_t kr = mach_port_request_notification(task, target, MACH_NOTIFY_NO_SENDERS, 0,
			                                                  right, hows[i], &previous);
			printf("%s %u: %#x", kindNames[kind], hows[i], kr);
			if (previous != 0x1234) printf(" previous %#x", previous);
			if (kind >= receiveOnly) {
				mach_port_type_t type = 0;
				mach_port_urefs_t sends = 0;
				kr = mach_port_type(task, right, &type);
				mach_port_get_refs(task, right, MACH_PORT_RIGHT_SEND, &sends);
				printf(", left %#x type %#x sends %u", kr, type, sends);
			}
			if (kind == receiveOnly) printf(", told %d", told(events));
			printf("\n");
		}
	}
	return 0;
}
