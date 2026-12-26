// A worker allowed to keep its signal mask stays parked when signalled.
// On reuse its handler runs before the next dispatch callback.
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#define check(e) do { if (!(e)) { fprintf(stderr, "failed %s\n", #e); exit(1); } } while (0)
static dispatch_semaphore_t done;
static mach_port_t worker;
static sigset_t one;
static _Atomic int calls;
static int on_reuse, blocked, pending;

static void handler(int sig) { calls++; }

static void work(void *again) {
	mach_port_t port = pthread_mach_thread_np(pthread_self());
	if (!again) {
		worker = port;
		check(!pthread_sigmask(SIG_UNBLOCK, &one, NULL));
	} else if (worker == port) {
		sigset_t mask, set;
		on_reuse = calls;
		check(!pthread_sigmask(SIG_SETMASK, NULL, &mask) && !sigpending(&set));
		blocked = !!sigismember(&mask, SIGUSR1);
		pending = !!sigismember(&set, SIGUSR1);
	}
	dispatch_semaphore_signal(done);
}

static int state(void) {
	thread_basic_info_data_t info;
	mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
	check(!thread_info(worker, THREAD_BASIC_INFO, (thread_info_t)&info, &count));
	return info.run_state;
}

static void submit(void *again) {
	dispatch_async_f(dispatch_get_global_queue(0, 0), again, work);
	check(!dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER));
}

int main(void) {
	alarm(10);
	check(signal(SIGUSR1, handler) != SIG_ERR);
	sigaddset(&one, SIGUSR1);
	check(!pthread_sigmask(SIG_BLOCK, &one, NULL));
	check(!syscall(SYS_bsdthread_ctl, 0x4000, one, 0, 0)); // WORKQ_ALLOW_SIGMASK
	done = dispatch_semaphore_create(0);
	for (int targeted = 0; targeted < 2; targeted++) {
		calls = 0;
		submit(NULL);
		for (int i = 0; i < 500; i++) {
			usleep(2000);
			if (state() == TH_STATE_WAITING) break;
		}
		check(state() == TH_STATE_WAITING);
		if (targeted) check(!syscall(SYS___pthread_kill, worker, SIGUSR1));
		else check(!kill(getpid(), SIGUSR1));
		usleep(40000);
		int parked = state(), early = calls;
		on_reuse = -1;
		for (int i = 0; i < 12 && on_reuse < 0; i++) {
			submit(&targeted);
			usleep(2000);
		}
		check(on_reuse >= 0);
		printf("targeted %d state %d calls %d on reuse %d blocked %d pending %d total %d\n",
		    targeted, parked, early, on_reuse, blocked, pending, calls);
	}
	return 0;
}
