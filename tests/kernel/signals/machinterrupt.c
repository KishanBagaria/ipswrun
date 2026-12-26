// Signals interrupt the Mach trap. The library retries unless told not to,
// including only the receive half when the send already succeeded.
#include <mach/mach.h>
#include <mach/semaphore.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define check(e) do { if (!(e)) { fprintf(stderr, "failed %s\n", #e); exit(1); } } while (0)

enum operation { receive, send_full, exchange, semaphore };
static enum operation op;
static _Atomic int caught;
static pthread_t waiter;
static thread_t thread;
static mach_port_t port;
static semaphore_t sem;

static mach_msg_header_t header(mach_port_t dest, int id) {
	return (mach_msg_header_t){.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0),
	                           .msgh_size = sizeof(mach_msg_header_t), .msgh_remote_port = dest, .msgh_id = id};
}

static void put(mach_port_t dest, int id) {
	mach_msg_header_t m = header(dest, id);
	check(!mach_msg(&m, MACH_SEND_MSG | MACH_SEND_TIMEOUT, m.msgh_size, 0, 0, 0, 0));
}

struct buffer {
	mach_msg_header_t h;
	mach_msg_max_trailer_t trailer;
};

static int take(mach_port_t p) {
	struct buffer msg = {0};
	int r = mach_msg(&msg.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof msg, p, 0, 0);
	check(!r || r == MACH_RCV_TIMED_OUT);
	return r ? -1 : msg.h.msgh_id;
}

static void handler(int sig) { ++caught; }

static void *interrupt(void *unused) {
	thread_basic_info_data_t b;
	for (int i = 0; ; i++) {
		check(i < 200);
		usleep(2000);
		mach_msg_type_number_t n = THREAD_BASIC_INFO_COUNT;
		check(!thread_info(thread, THREAD_BASIC_INFO, (thread_info_t)&b, &n));
		if (b.run_state == TH_STATE_WAITING) break;
	}
	check(b.flags == (op == send_full ? 0 : TH_FLAGS_SWAPPED));
	check(!pthread_kill(waiter, SIGUSR1));
	for (int i = 0; !caught && i < 200; i++) usleep(2000);
	check(caught == 1); // must run before anything can complete the original wait
	if (op == semaphore) check(!semaphore_signal(sem));
	else if (op == send_full) check(take(port) == 21);
	else put(port, 42);
	return NULL;
}

static mach_port_t channel(void) {
	mach_port_t p;
	check(!mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p));
	check(!mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND));
	mach_port_limits_t attr = {.mpl_qlimit = 1};
	check(!mach_port_set_attributes(mach_task_self(), p, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&attr, MACH_PORT_LIMITS_INFO_COUNT));
	return p;
}

static void run(int stop, int restart) {
	caught = 0;
	struct sigaction sa = {.sa_handler = handler, .sa_flags = restart ? SA_RESTART : 0};
	check(!sigaction(SIGUSR1, &sa, NULL));
	mach_port_t requests = channel();
	port = channel();
	if (op == send_full) put(port, 21);
	if (op == semaphore) check(!semaphore_create(mach_task_self(), &sem, SYNC_POLICY_FIFO, 0));
	mach_msg_option_t opts = 0;
	if (op != send_full) opts |= MACH_RCV_MSG | MACH_RCV_TIMEOUT | (stop ? MACH_RCV_INTERRUPT : 0);
	if (op != receive) opts |= MACH_SEND_MSG | MACH_SEND_TIMEOUT | (stop ? MACH_SEND_INTERRUPT : 0);
	struct buffer msg = {.h = header(op == exchange ? requests : port, 22)};
	pthread_t t;
	check(!pthread_create(&t, NULL, interrupt, NULL));
	int r = op == semaphore ? semaphore_timedwait(sem, (mach_timespec_t){2, 0}) :
		mach_msg(&msg.h, opts, op == receive ? 0 : msg.h.msgh_size, op == send_full ? 0 : sizeof msg,
		         op == send_full ? 0 : port, 2000, MACH_PORT_NULL);
	check(!pthread_join(t, NULL) && caught == 1);
	switch (op) {
	case semaphore:
		check(r == KERN_ABORTED && !semaphore_timedwait(sem, (mach_timespec_t){0, 0}));
		check(!semaphore_destroy(mach_task_self(), sem));
		break;
	case send_full: {
		check(r == (stop ? MACH_SEND_INTERRUPTED : 0));
		check(take(port) == (stop ? -1 : 22));
		mach_port_urefs_t refs;
		check(!mach_port_get_refs(mach_task_self(), port, MACH_PORT_RIGHT_SEND, &refs));
		check(MACH_MSGH_BITS_REMOTE(msg.h.msgh_bits) == MACH_MSG_TYPE_MOVE_SEND);
		printf("send %s, restart %d: %u send refs\n", stop ? "interrupted" : "retried", restart, refs);
		break;
	}
	case exchange:
		check(take(requests) == 22 && take(requests) == -1);
		// fall through
	case receive:
		check(r == (stop ? MACH_RCV_INTERRUPTED : 0));
		check(msg.h.msgh_id == (stop ? 22 : 42) && take(port) == (stop ? 42 : -1));
		break;
	}
	check(!mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1));
	check(!mach_port_mod_refs(mach_task_self(), requests, MACH_PORT_RIGHT_RECEIVE, -1));
}

int main(void) {
	waiter = pthread_self();
	thread = mach_thread_self();
	for (op = receive; op <= semaphore; op++)
		for (int stop = 0; stop < (op == semaphore ? 1 : 2); stop++)
			for (int restart = 0; restart < 2; restart++) run(stop, restart);
	printf("handler before wake, receive retried or interrupted, single request, semaphore aborted\n");
}
