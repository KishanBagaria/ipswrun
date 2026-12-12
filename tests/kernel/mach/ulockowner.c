// Observe an unfair lock's wake permission through a mismatching wait,
// which reports how many threads are still queued.
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static uint32_t word;
static int gate[2], ready[2], waited;

static int call(int n, int op, uint64_t value) {
	int r = syscall(n, op, &word, value, 2000000);
	return r < 0 ? -errno : r;
}

static void *holder(void *arg) {
	char c;
	if (read(gate[0], &c, 1) != 1) abort();
	return NULL;
}

static void *worker(void *arg) {
	if (write(ready[1], "x", 1) != 1) abort();
	waited = call(515, (int)(long)arg, word);
	return NULL;
}

static void run(int kind, uint32_t owner) {
	pthread_t t;
	char c;
	word = owner & ~1u;
	if (pthread_create(&t, NULL, worker, (void *)(long)kind) || read(ready[0], &c, 1) != 1) exit(1);
	for (int i = 0; i < 100 && call(515, kind, 0) != 1; i++) usleep(1000);
	int first = kind == 2 ? call(516, 2, 0) : call(516, 0x201, owner);
	usleep(10000);
	int queued = call(515, kind, 0);
	int allowed = kind == 2 ? call(516, 0x402, 0) : call(516, 0x201, pthread_mach_thread_np(t));
	if (pthread_join(t, NULL)) exit(1);
	printf("%d: first %d queued %d allowed %d waited %d\n", kind, first, queued, allowed, waited);
}

int main(void) {
	pthread_t t;
	if (pipe(gate) || pipe(ready) || pthread_create(&t, NULL, holder, NULL)) return 1;
	uint32_t owner = pthread_mach_thread_np(t);
	run(1, owner);
	run(2, owner);
	if (write(gate[1], "x", 1) != 1 || pthread_join(t, NULL)) return 1;
	return 0;
}
