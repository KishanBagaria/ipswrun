// Signal a runnable reader or interrupt one behind a queue of CPU-bound
// threads. Pass "timing" for per-trial latency in microseconds.
#include <errno.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define check(e) do { if (!(e)) { fprintf(stderr, "failed %s at %d\n", #e, __LINE__); exit(1); } } while (0)
enum { peers = 24 };
static int pipefd[2], separate[2], calls, blocked, count;
static pthread_t threads[peers + 1];
static _Atomic int ready, handled, ahead;
static _Atomic uint64_t taken;
static sigset_t one;
static mach_timebase_info_data_t scale;

static void handler(int sig) {
	taken = mach_absolute_time();
	handled++;
}

static void *worker(void *arg) {
	int i = (int)(uintptr_t)arg, target = i == count;
	if (target) check(!pthread_sigmask(SIG_UNBLOCK, &one, NULL));
	char c;
	ready = i + 1;
	ssize_t n = read((target && blocked ? separate : pipefd)[0], &c, 1);
	if (target) check(n == 1 || (n < 0 && errno == EINTR));
	else {
		check(n == 1);
		if (!handled) ahead++;
	}
	while (!handled) {
		if (calls) getppid();
	}
	return NULL;
}

static void start(int i) {
	check(!pthread_create(&threads[i], NULL, worker, (void *)(uintptr_t)i));
	for (int k = 0; k < 1000; k++) {
		usleep(300);
		if (ready != i + 1) continue;
		thread_basic_info_data_t info;
		mach_msg_type_number_t n = THREAD_BASIC_INFO_COUNT;
		check(!thread_info(pthread_mach_thread_np(threads[i]), THREAD_BASIC_INFO, (thread_info_t)&info, &n));
		if (info.run_state == TH_STATE_WAITING) return;
	}
	exit(2);
}

static void trial(int process, int timing) {
	ready = handled = ahead = 0;
	taken = 0;
	check(!pipe(pipefd) && !pipe(separate));
	for (int i = 0; i <= count; i++) start(i);
	char data[peers + 1] = {0};
	int len = count + !blocked;
	if (len) check(write(pipefd[1], data, len) == len);
	uint64_t sent = mach_absolute_time();
	if (process) check(!kill(getpid(), SIGUSR1));
	else check(!pthread_kill(threads[count], SIGUSR1));
	for (int i = 0; i <= count; i++) check(!pthread_join(threads[i], NULL));
	check(handled == 1);
	if (timing) {
		double us = (taken - sent) * (double)scale.numer / (scale.denom * 1000.0);
		printf("%d %d %d %d %d %.1f\n", count, blocked, calls, process, ahead, us);
	}
	for (int i = 0; i < 2; i++) {
		close(pipefd[i]);
		close(separate[i]);
	}
}

int main(int argc, char **argv) {
	int timing = argc > 1 && !strcmp(argv[1], "timing");
	alarm(30);
	check(!mach_timebase_info(&scale));
	sigaddset(&one, SIGUSR1);
	check(!pthread_sigmask(SIG_BLOCK, &one, NULL));
	struct sigaction sa = {.sa_handler = handler};
	check(!sigaction(SIGUSR1, &sa, NULL));
	for (calls = 0; calls <= 1; calls++) {
		for (int process = 0; process <= 1; process++) {
			for (blocked = 0; blocked <= 1; blocked++) {
				for (count = timing ? 0 : peers; count <= peers; count += 8)
					trial(process, timing);
				if (!timing) printf("syscalls %d process %d blocked %d handled %d\n", calls, process, blocked, handled);
			}
		}
	}
	return 0;
}
