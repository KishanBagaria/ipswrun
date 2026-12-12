// A signal-and-wait on A lets B know the wait is armed without a sleep.
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include "eventlink.h"

static mach_port_t a, b;
static int status;
static uint64_t count;
static void handler(int sig) {}

static void *worker(void *unused) {
	count = 2;
	status = mach_eventlink_signal_wait_until(a, &count, 0, 0, 1, 0);
	return NULL;
}

int main(void) {
	setbuf(stdout, NULL);
	signal(SIGUSR1, handler);
	for (int i = 0; i < 5; i++) {
		mach_port_t pair[2];
		if (mach_eventlink_create(mach_task_self(), 1, pair)) return 1;
		a = pair[0], b = pair[1];
		if (mach_eventlink_associate(a, 0, 0, 0, 0, 0, 1) ||
		    mach_eventlink_associate(b, mach_thread_self(), 0, 0, 0, 0, 0)) return 2;
		mach_eventlink_signal(b, 1);
		pthread_t thread;
		if (pthread_create(&thread, NULL, worker, NULL)) return 3;
		uint64_t seen = 0;
		if (mach_eventlink_wait_until(b, &seen, 0, 1, 0) || seen != 1) return 4;
		uint64_t competing = 9;
		int kr = mach_eventlink_wait_until(a, &competing, 1, 1, 0);
		printf("competing %d/%llu ", kr, competing);
		switch (i) {
		case 0:
			mach_eventlink_signal(b, 999);
			mach_eventlink_signal(b, 0);
			break;
		case 1: mach_eventlink_disassociate(a, 0); break;
		case 2: mach_eventlink_destroy(b); break;
		case 3: mach_port_deallocate(mach_task_self(), a); break;
		case 4: pthread_kill(thread, SIGUSR1); break;
		}
		pthread_join(thread, NULL);
		printf("worker %d/%llu\n", status, count);
		if (i != 3) mach_port_deallocate(mach_task_self(), a);
		if (i != 2) mach_port_deallocate(mach_task_self(), b);
	}
	return 0;
}
