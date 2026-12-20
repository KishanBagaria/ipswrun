// Two ports whose sources libdispatch serves on one serial queue, a message sent to the port with
// the higher name and then one to the port with the lower name: the kernel's kqueue tells of a
// port when its note becomes active, at the back of those already told of, so the handlers run
// in the order the messages came, whatever the ports' names. A reply that comes before a message
// on another port is heard first, which a program may rely on (ViewBridge's phases do). It prints
// the same natively on a Mac as under ipswrun.
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <stdatomic.h>
#include <stdio.h>
#include <unistd.h>

static void send_to(mach_port_t to) {
	mach_msg_header_t h = {MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0), sizeof h, to, MACH_PORT_NULL, 0, 7};
	mach_msg(&h, MACH_SEND_MSG, sizeof h, 0, 0, 0, 0);
}

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	const int rounds = 50;
	int in_order = 0, heard = 0;
	for (int round = 0; round < rounds; round++) {
		mach_port_t a, b;
		mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &a);
		mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &b);
		mach_port_t ports[2] = {a > b ? a : b, a > b ? b : a}; // the higher name first
		dispatch_queue_t queue = dispatch_queue_create("com.example.ipswrun.order", DISPATCH_QUEUE_SERIAL);
		dispatch_semaphore_t done = dispatch_semaphore_create(0);
		__block _Atomic int seen = 0;
		__block mach_port_t first = MACH_PORT_NULL;
		dispatch_source_t sources[2];
		for (int i = 0; i < 2; i++) {
			mach_port_t port = ports[i];
			sources[i] = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_RECV, port, 0, queue);
			dispatch_source_set_event_handler(sources[i], ^{
				struct {
					mach_msg_header_t h;
					char trailer[64];
				} m;
				mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, port, 0, MACH_PORT_NULL);
				if (atomic_fetch_add(&seen, 1) == 0)
					first = port;
				else
					dispatch_semaphore_signal(done);
			});
			dispatch_activate(sources[i]);
		}
		usleep(2000); // the sources' notes are in the kernel
		send_to(ports[0]);
		send_to(ports[1]);
		if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0)
			heard++;
		if (first == ports[0])
			in_order++;
		for (int i = 0; i < 2; i++)
			dispatch_source_cancel(sources[i]);
	}
	printf("both messages were heard in %d rounds of %d\n", heard, rounds);
	printf("the one sent first was heard first in %d rounds of %d\n", in_order, rounds);
	return 0;
}
