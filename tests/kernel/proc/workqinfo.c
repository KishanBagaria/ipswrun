// PROC_PIDWORKQUEUEINFO before initialization, after open, and in a worker.
#include <dispatch/dispatch.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

extern int proc_pidinfo(int, int, uint64_t, void *, int);

static void probe(const char *label, int size) {
	unsigned info[5] = {0};
	errno = 0;
	int n = proc_pidinfo(getpid(), 12, 0, info, size);
	printf("%s %d %d threads %d running %d blocked %d state %u\n",
	       label, n, errno, !!info[0], !!info[1], !!info[2], info[3]);
}

static void worker(void *done) {
	probe("worker", 16);
	dispatch_semaphore_signal(done);
}

int main(void) {
	probe("short", 15);
	probe("start", 16);
	for (int i = 0; i < 2; ++i) {
		printf("open %d\n", syscall(367));
		probe("opened", 20);
	}
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	dispatch_async_f(dispatch_get_global_queue(0, 0), done, worker);
	return dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5*NSEC_PER_SEC)) != 0;
}
