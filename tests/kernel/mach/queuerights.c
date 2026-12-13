// Does a queued message keep its destination's last send right alive?
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>

static unsigned notification(mach_port_t events) {
	union {
		mach_no_senders_notification_t event;
		unsigned char room[256];
	} msg;
	int kr = mach_msg(&msg.event.not_header, MACH_RCV_MSG | MACH_RCV_TIMEOUT,
	                  0, sizeof msg, events, 0, MACH_PORT_NULL);
	if (kr == MACH_RCV_TIMED_OUT) return 0;
	if (kr || msg.event.not_header.msgh_id != MACH_NOTIFY_NO_SENDERS || !msg.event.not_count) exit(1);
	return msg.event.not_count;
}

static void check(mach_msg_type_name_t how, int small) {
	mach_port_t task = mach_task_self(), dest, events, previous;
	if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &dest) ||
	    mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &events)) exit(2);
	if (how != MACH_MSG_TYPE_MAKE_SEND &&
	    mach_port_insert_right(task, dest, dest, MACH_MSG_TYPE_MAKE_SEND)) exit(3);
	struct {
		mach_msg_header_t h;
		unsigned char body[128];
	} msg = {.h = {.msgh_bits = MACH_MSGH_BITS(how, 0), .msgh_size = sizeof msg,
	               .msgh_remote_port = dest, .msgh_id = 123}};
	if (mach_msg(&msg.h, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof msg, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL)) exit(4);
	if (mach_port_request_notification(task, dest, MACH_NOTIFY_NO_SENDERS, 0, events,
	                                   MACH_MSG_TYPE_MAKE_SEND_ONCE, &previous) || previous) exit(5);
	if (how == MACH_MSG_TYPE_COPY_SEND && mach_port_deallocate(task, dest)) exit(6);
	unsigned before = notification(events);
	union {
		mach_msg_header_t header;
		unsigned char room[256];
	} incoming;
	int kr = mach_msg(&incoming.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT,
	                  0, small ? 64 : sizeof incoming, dest, 0, MACH_PORT_NULL);
	if (small ? kr != MACH_RCV_TOO_LARGE : kr || incoming.header.msgh_id != 123) exit(7);
	unsigned after = notification(events);
	printf("send %u %s receive %#x no-senders before %u after %u\n",
	       how, small ? "small" : "normal", kr, before, after);
}

int main(void) {
	for (int small = 0; small <= 1; small++) {
		check(MACH_MSG_TYPE_COPY_SEND, small);
		check(MACH_MSG_TYPE_MAKE_SEND, small);
		check(MACH_MSG_TYPE_MOVE_SEND, small);
	}
	return 0;
}
