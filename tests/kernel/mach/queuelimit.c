// A full Mach message queue: ordinary sends wait for room, send-once
// messages can pass the limit, and draining and growing both wake senders.
#include <mach/mach.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void limit(mach_port_t port, unsigned n) {
	mach_port_limits_t limits = {.mpl_qlimit = n};
	if (mach_port_set_attributes(mach_task_self(), port, MACH_PORT_LIMITS_INFO,
	                             (mach_port_info_t)&limits, MACH_PORT_LIMITS_INFO_COUNT)) exit(2);
}

static mach_port_t newport(unsigned n) {
	mach_port_t port, task = mach_task_self();
	if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &port) ||
	    mach_port_insert_right(task, port, port, MACH_MSG_TYPE_MAKE_SEND)) exit(1);
	limit(port, n);
	return port;
}

static mach_port_status_t status(mach_port_t port) {
	mach_port_status_t s;
	mach_msg_type_number_t count = MACH_PORT_RECEIVE_STATUS_COUNT;
	if (mach_port_get_attributes(mach_task_self(), port, MACH_PORT_RECEIVE_STATUS,
	                             (mach_port_info_t)&s, &count)) exit(3);
	return s;
}

static int sendmsgid(mach_port_t port, int id, mach_msg_type_name_t how, unsigned timeout) {
	mach_msg_header_t msg = {.msgh_bits = MACH_MSGH_BITS(how, 0), .msgh_size = sizeof msg,
	                         .msgh_remote_port = port, .msgh_id = id};
	return mach_msg(&msg, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof msg, 0, MACH_PORT_NULL, timeout, MACH_PORT_NULL);
}

static int receive(mach_port_t port) {
	struct {
		mach_msg_header_t h;
		mach_msg_max_trailer_t trailer;
	} msg;
	int kr = mach_msg(&msg.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof msg, port, 0, MACH_PORT_NULL);
	return kr ? -1 : msg.h.msgh_id;
}

struct attempt {
	mach_port_t port;
	atomic_int stage;
	int result;
};

static void *sender(void *arg) {
	struct attempt *a = arg;
	atomic_store(&a->stage, 1);
	a->result = sendmsgid(a->port, 12, MACH_MSG_TYPE_COPY_SEND, 2000);
	atomic_store(&a->stage, 2);
	return NULL;
}

static void wake(int action) {
	struct attempt a = {.port = newport(1)};
	if (sendmsgid(a.port, 11, MACH_MSG_TYPE_COPY_SEND, 0)) exit(4);
	pthread_t thread;
	if (pthread_create(&thread, NULL, sender, &a)) exit(5);
	for (int i = 0; i < 1000 && !atomic_load(&a.stage); i++) usleep(1000);
	usleep(20000);
	int blocked = atomic_load(&a.stage) == 1;
	thread_basic_info_data_t info = {0};
	mach_msg_type_number_t n = THREAD_BASIC_INFO_COUNT;
	int kr = thread_info(pthread_mach_thread_np(thread), THREAD_BASIC_INFO, (thread_info_t)&info, &n);
	printf("thread info %#x state %d flags %#x\n", kr, info.run_state, info.flags);
	if (action == 2) {
		if (mach_port_mod_refs(mach_task_self(), a.port, MACH_PORT_RIGHT_RECEIVE, -1)) exit(7);
		if (pthread_join(thread, NULL)) exit(6);
		printf("destroy send %#x\n", a.result);
		return;
	}
	int first;
	if (action) limit(a.port, 2);
	else first = receive(a.port);
	if (pthread_join(thread, NULL)) exit(6);
	if (action) first = receive(a.port);
	int second = receive(a.port);
	printf("%s blocked %d send %#x ids %d %d remaining %u\n", action ? "grow" : "drain",
	       blocked, a.result, first, second, status(a.port).mps_msgcount);
}

int main(void) {
	mach_port_t port = newport(1);
	int initial = sendmsgid(port, 1, MACH_MSG_TYPE_COPY_SEND, 0);
	int immediate = sendmsgid(port, 2, MACH_MSG_TYPE_COPY_SEND, 0);
	int timed = sendmsgid(port, 3, MACH_MSG_TYPE_COPY_SEND, 10);
	printf("full initial %#x immediate %#x timed %#x count %u\n", initial, immediate, timed, status(port).mps_msgcount);
	int once = sendmsgid(port, 4, MACH_MSG_TYPE_MAKE_SEND_ONCE, 0);
	printf("send once %#x count %u\n", once, status(port).mps_msgcount);
	int first = receive(port);
	int still = sendmsgid(port, 5, MACH_MSG_TYPE_COPY_SEND, 0);
	int second = receive(port);
	int again = sendmsgid(port, 6, MACH_MSG_TYPE_COPY_SEND, 0);
	printf("ids %d %d still full %#x after drain %#x id %d\n", first, second, still, again, receive(port));
	mach_port_t zero = newport(0);
	int atzero = sendmsgid(zero, 7, MACH_MSG_TYPE_COPY_SEND, 0);
	mach_port_status_t s = status(zero);
	printf("zero limit %u send %#x count %u\n", s.mps_qlimit, atzero, s.mps_msgcount);
	wake(0);
	wake(1);
	wake(2);
	return 0;
}
