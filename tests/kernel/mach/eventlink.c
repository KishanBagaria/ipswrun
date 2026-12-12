// Mach eventlinks return a Mach error in the top byte and a 56-bit count.
// Call the shipped library entry points, including its MIG stubs.
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "eventlink.h"

static void waitfor(const char *label, mach_port_t port, uint64_t count, unsigned opt, unsigned clock, int both) {
	int kr = both ? mach_eventlink_signal_wait_until(port, &count, 99, opt, clock, 1)
	              : mach_eventlink_wait_until(port, &count, opt, clock, 1);
	printf("%s: %d count %llu\n", label, kr, count);
}

static int bindto(mach_port_t port, mach_port_t thread, unsigned opt) {
	return mach_eventlink_associate(port, thread, 0, 0, 0, 0, opt);
}

static void describe(const char *label, mach_port_t port) {
	mach_port_type_t type = 0;
	int kr = mach_port_type(mach_task_self(), port, &type);
	printf("%s: type %d/%x signal %d\n", label, kr, type, mach_eventlink_signal(port, 1));
}

int main(void) {
	setbuf(stdout, NULL);
	mach_port_t pair[2], task = mach_task_self(), thread = mach_thread_self();
	printf("bad ports: null %d dead %d task %d\n", mach_eventlink_signal(0, 1),
	       mach_eventlink_signal(MACH_PORT_DEAD, 1), mach_eventlink_signal(task, 1));
	waitfor("bad wait", 0, UINT64_MAX, 1, 1, 0);
	waitfor("clock first", 0, 7, 1, 0, 0);
	printf("create: none %d copyin %d unknown %d\n", mach_eventlink_create(task, 0, pair),
	       mach_eventlink_create(task, 2, pair), mach_eventlink_create(task, 3, pair));
	if (mach_eventlink_create(task, 1, pair)) return 1;
	mach_port_t a = pair[0], b = pair[1];
	printf("pair: distinct %d nonzero %d\n", a != b, a != 0 && b != 0);
	waitfor("unbound", a, 9, 1, 1, 1);
	printf("disassociate empty %d\n", mach_eventlink_disassociate(a, 0));
	printf("invalid: no thread %d thread with wildcard %d address %d\n",
	       bindto(a, 0, 0), bindto(a, thread, 1), mach_eventlink_associate(a, thread, 1, 0, 0, 0, 0));
	printf("associate %d\n", bindto(a, thread, 0));
	printf("duplicate %d wildcard %d\n", bindto(a, thread, 0), bindto(b, 0, 1));
	waitfor("empty", b, 5, 1, 1, 0);
	waitfor("expired", a, 7, 0, 1, 0);
	printf("signals: zero %d large %d\n", mach_eventlink_signal(b, 0), mach_eventlink_signal(b, 999));
	waitfor("pending", a, 0, 1, 1, 0);
	waitfor("pending again", a, 0, 1, 1, 0);
	waitfor("exchange", a, 2, 1, 1, 1);
	waitfor("other end", b, 0, 1, 1, 0);
	waitfor("bad clock", a, 12, 1, 2, 1);
	waitfor("unknown flags", a, 2, 3, 1, 0);
	printf("bad disassociate %d\n", mach_eventlink_disassociate(a, 1));
	printf("disassociate %d\n", mach_eventlink_disassociate(a, 0));
	waitfor("unbound again", a, 0, 1, 1, 0);
	printf("reassociate %d\n", bindto(a, thread, 0));
	waitfor("old signals", a, 0, 1, 1, 0);
	printf("destroy %d\n", mach_eventlink_destroy(a));
	describe("destroyed", a);
	describe("peer", b);
	waitfor("peer wait", b, 19, 1, 1, 0);
	printf("peer associate %d disassociate %d\n", bindto(b, thread, 0), mach_eventlink_disassociate(b, 0));
	printf("destroy peer %d\n", mach_eventlink_destroy(b));
	if (mach_eventlink_create(task, 1, pair)) return 1;
	a = pair[0], b = pair[1];
	printf("wild %d\n", bindto(a, 0, 1));
	waitfor("wild timeout", a, 1, 0, 1, 0);
	waitfor("wild retry", a, 0, 1, 1, 0);
	mach_eventlink_signal(b, 1);
	waitfor("wild first", a, 0, 1, 1, 0);
	mach_eventlink_signal(b, 1);
	waitfor("wild second", a, 0, 1, 1, 0);
	mach_port_mod_refs(task, a, MACH_PORT_RIGHT_SEND, 1);
	printf("destroy retained %d\n", mach_eventlink_destroy(a));
	describe("retained", a);
	mach_port_deallocate(task, a);
	mach_port_deallocate(task, b);
	if (mach_eventlink_create(task, 1, pair)) return 1;
	mach_port_deallocate(task, pair[0]);
	describe("last sender gone", pair[1]);
	mach_port_deallocate(task, pair[1]);
	mach_port_t receive;
	mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &receive);
	describe("receive only", receive);
	return 0;
}
