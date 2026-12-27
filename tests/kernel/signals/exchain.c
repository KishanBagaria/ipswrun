// A thread exception server can change the task handler before declining
// the fault. Identify the handler by its exception_raise message format.
#include <mach/exc.h>
#include <mach/mach.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define check(e) do { if (!(e)) { fprintf(stderr, "failed %s at %d\n", #e, __LINE__); exit(1); } } while (0)
static mach_port_t port;
static sigjmp_buf back;
static _Atomic int calls, next, task_id;
static volatile sig_atomic_t signum;

static void install(int mode) {
	check(!task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, mode ? port : MACH_PORT_NULL,
		EXCEPTION_DEFAULT | (mode == 2 ? MACH_EXCEPTION_CODES : 0), THREAD_STATE_NONE));
}

static void *serve(void *arg) {
	for (;;) {
		struct {
			__Request__exception_raise_t req;
			mach_msg_max_trailer_t trailer;
		} msg;
		__Request__exception_raise_t *req = &msg.req;
		check(!mach_msg(&req->Head, MACH_RCV_MSG, 0, sizeof msg, port, 0, MACH_PORT_NULL));
		check(req->exception == EXC_BAD_ACCESS);
		if (++calls == 1) {
			check(req->Head.msgh_id == 2401);
			install(next);
		} else {
			check(calls == 2);
			task_id = req->Head.msgh_id;
		}
		check(!mach_port_deallocate(mach_task_self(), req->thread.name));
		check(!mach_port_deallocate(mach_task_self(), req->task.name));
		__Reply__exception_raise_t reply = {
			.Head.msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REMOTE(req->Head.msgh_bits), 0),
			.Head.msgh_remote_port = req->Head.msgh_remote_port,
			.Head.msgh_id = req->Head.msgh_id + 100,
			.NDR = NDR_record, .RetCode = KERN_FAILURE
		};
		check(!mach_msg(&reply.Head, MACH_SEND_MSG, sizeof reply, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL));
	}
}

static void caught(int s) {
	signum = s;
	siglongjmp(back, 1);
}

static void trial(int before, int after) {
	install(before);
	next = after;
	calls = task_id = 0;
	if (!sigsetjmp(back, 1)) {
		(void)*(volatile int *)8;
		exit(2);
	}
	printf("task %d -> %d calls %d id %d signal %d\n", before, after, calls, task_id, signum);
}

int main(void) {
	setbuf(stdout, NULL);
	alarm(10);
	struct sigaction sa = {.sa_handler = caught};
	check(!sigaction(SIGSEGV, &sa, NULL));
	check(!sigaction(SIGBUS, &sa, NULL));
	check(!mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port));
	check(!mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND));
	pthread_t server;
	check(!pthread_create(&server, NULL, serve, NULL));
	check(!thread_set_exception_ports(mach_thread_self(), EXC_MASK_BAD_ACCESS,
		port, EXCEPTION_DEFAULT, THREAD_STATE_NONE));
	for (int i = 0; i <= 2; i++)
		for (int j = 0; j <= 2; j++)
			trial(i, j);
	return 0;
}
