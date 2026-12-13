// Send-possible and dead-name requests share the same notification slot.
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>

static mach_port_t task, dest, events;

static mach_port_t port(void) {
	mach_port_t p;
	if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &p) ||
	    mach_port_insert_right(task, p, p, MACH_MSG_TYPE_MAKE_SEND)) exit(1);
	return p;
}

static void limit(unsigned n) {
	mach_port_limits_t l = {.mpl_qlimit = n};
	if (mach_port_set_attributes(task, dest, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&l, MACH_PORT_LIMITS_INFO_COUNT)) exit(2);
}

static void request(int id, unsigned sync, mach_port_t to) {
	mach_port_t old = MACH_PORT_NULL;
	int kr = mach_port_request_notification(task, dest, id, sync, to, MACH_MSG_TYPE_MAKE_SEND_ONCE, &old);
	mach_port_type_t type = 0;
	if (mach_port_type(task, dest, &type)) exit(3);
	mach_port_type_t previous = 0;
	if (old && mach_port_type(task, old, &previous)) exit(4);
	printf("request %d sync %u result %d type %#x previous %#x\n", id, sync, kr, type, previous);
}

static int sendit(int notify, int once) {
	mach_msg_header_t h = {.msgh_bits = MACH_MSGH_BITS(once ? MACH_MSG_TYPE_MAKE_SEND_ONCE : MACH_MSG_TYPE_COPY_SEND, 0),
	                       .msgh_remote_port = dest, .msgh_id = 123, .msgh_size = sizeof h};
	return mach_msg(&h, MACH_SEND_MSG | MACH_SEND_TIMEOUT | (notify ? MACH_SEND_NOTIFY : 0), sizeof h, 0, 0, 0, 0);
}

static int next(mach_port_t from) {
	union {
		mach_send_possible_notification_t event;
		unsigned char room[256];
	} msg;
	mach_msg_header_t *h = &msg.event.not_header;
	int kr = mach_msg(h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof msg, from, 0, 0);
	if (kr == MACH_RCV_TIMED_OUT) return 0;
	if (kr) exit(5);
	if (h->msgh_id == MACH_NOTIFY_SEND_ONCE) return h->msgh_id;
	if (from == events && (h->msgh_size != 36 || msg.event.not_port != dest)) exit(6);
	return h->msgh_id;
}

static void check(const char *when) {
	mach_port_type_t type;
	if (mach_port_type(task, dest, &type)) exit(7);
	mach_port_name_array_t names;
	mach_port_type_array_t types;
	mach_msg_type_number_t n, nt;
	if (mach_port_names(task, &names, &n, &types, &nt) || n != nt) exit(15);
	mach_port_type_t listed = 0;
	for (unsigned i = 0; i < n; i++) if (names[i] == dest) listed = types[i];
	vm_deallocate(task, (vm_address_t)names, n * sizeof *names);
	vm_deallocate(task, (vm_address_t)types, nt * sizeof *types);
	printf("%s type %#x listed %#x event %d\n", when, type, listed, next(events));
	if (type == MACH_PORT_TYPE_DEAD_NAME) {
		mach_port_urefs_t refs;
		if (mach_port_get_refs(task, dest, MACH_PORT_RIGHT_DEAD_NAME, &refs)) exit(16);
		printf("dead refs %u\n", refs);
	}
}

static void drain(void) {
	if (next(dest) != 123) exit(8);
}

int main(void) {
	task = mach_task_self();
	dest = port();
	events = port();
	limit(1);
	request(MACH_NOTIFY_SEND_POSSIBLE, 1, events);
	check("empty");
	request(MACH_NOTIFY_SEND_POSSIBLE, 0, events);
	if (sendit(1, 0)) return 9;
	drain();
	check("successful send");
	if (sendit(0, 0)) return 10;
	printf("ordinary full %#x\n", sendit(0, 0));
	drain();
	check("unarmed drain");
	if (sendit(0, 0)) return 11;
	printf("notify full %#x\n", sendit(1, 0));
	check("armed");
	drain();
	check("armed drain");
	if (sendit(0, 0)) return 12;
	request(MACH_NOTIFY_SEND_POSSIBLE, 1, events);
	limit(2);
	check("raised limit");
	drain();
	check("after raise and drain");
	limit(1);
	if (sendit(0, 0) || sendit(0, 1)) return 13;
	request(MACH_NOTIFY_SEND_POSSIBLE, 1, events);
	drain();
	check("still full");
	drain();
	check("second drain");
	request(MACH_NOTIFY_SEND_POSSIBLE, 0, events);
	request(MACH_NOTIFY_DEAD_NAME, 0, events);
	request(MACH_NOTIFY_SEND_POSSIBLE, 0, MACH_PORT_NULL);
	request(MACH_NOTIFY_SEND_POSSIBLE, 0, events);
	if (mach_port_mod_refs(task, dest, MACH_PORT_RIGHT_RECEIVE, -1)) return 14;
	check("destroyed");
	request(MACH_NOTIFY_SEND_POSSIBLE, 0, events);
	check("already dead");
	request(MACH_NOTIFY_DEAD_NAME, 0, events);
	check("dead sync zero");
	request(MACH_NOTIFY_DEAD_NAME, 1, events);
	check("dead sync one");
	if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &dest)) return 17;
	request(MACH_NOTIFY_SEND_POSSIBLE, 0, events);
	if (mach_port_mod_refs(task, dest, MACH_PORT_RIGHT_RECEIVE, -1)) return 18;
	printf("deleted event %d\n", next(events));
	return 0;
}
