// A signal can interrupt the oldest mutex waiter before or during
// the unlock. Compare first-fit and fair-share acquisition order,
// then put a reader in different positions among writers.
#include <errno.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define check(e) do { if (!(e)) { fprintf(stderr, "failed %s at %d\n", #e, __LINE__); exit(1); } } while (0)

static pthread_mutex_t mutex;
static pthread_rwlock_t rw;
static int reader;
static _Atomic int armed, held, seen, order;
static pthread_t threads[4];

static void handler(int sig) {
	seen++;
	while (held) {}
}

static void *waiter(void *arg) {
	int n = (int)(uintptr_t)arg;
	armed = n;
	if (reader < 0) check(!pthread_mutex_lock(&mutex));
	else if (reader == n) check(!pthread_rwlock_rdlock(&rw));
	else check(!pthread_rwlock_wrlock(&rw));
	order = order * 10 + n;
	if (reader < 0) check(!pthread_mutex_unlock(&mutex));
	else check(!pthread_rwlock_unlock(&rw));
	return NULL;
}

static void waiting(int i) {
	for (int j = 0; j < 500; j++) {
		usleep(1000);
		if (!armed) continue;
		thread_basic_info_data_t info;
		mach_msg_type_number_t n = THREAD_BASIC_INFO_COUNT;
		check(!thread_info(pthread_mach_thread_np(threads[i]), THREAD_BASIC_INFO, (thread_info_t)&info, &n));
		if (info.run_state == TH_STATE_WAITING) return;
	}
	exit(2);
}

static void trial(int policy, int which, int during) {
	if (reader < 0) {
		pthread_mutexattr_t attr;
		check(!pthread_mutexattr_init(&attr));
		check(!pthread_mutexattr_setpolicy_np(&attr, policy));
		check(!pthread_mutex_init(&mutex, &attr));
		check(!pthread_mutexattr_destroy(&attr));
		check(!pthread_mutex_lock(&mutex));
	} else {
		check(!pthread_rwlock_init(&rw, NULL));
		check(!pthread_rwlock_wrlock(&rw));
	}
	order = seen = 0;
	for (int i = 0; i < 3; i++) {
		armed = 0;
		check(!pthread_create(&threads[i], NULL, waiter, (void *)(uintptr_t)(i + 1)));
		waiting(i);
	}
	if (which >= 0) {
		held = during;
		check(!pthread_kill(threads[which], SIGUSR1));
		while (!seen) usleep(1000);
		if (!during) waiting(which);
	}
	if (reader < 0) check(!pthread_mutex_unlock(&mutex));
	else check(!pthread_rwlock_unlock(&rw));
	if (during) usleep(25000);
	held = 0;
	for (int i = 0; i < 3; i++) check(!pthread_join(threads[i], NULL));
	if (reader < 0) {
		check(!pthread_mutex_trylock(&mutex));
		check(!pthread_mutex_unlock(&mutex));
		check(!pthread_mutex_destroy(&mutex));
		printf("mutex %d ", policy);
	} else {
		check(!pthread_rwlock_trywrlock(&rw));
		check(!pthread_rwlock_unlock(&rw));
		check(!pthread_rwlock_destroy(&rw));
		printf("reader %d ", reader);
	}
	printf("target %d during %d seen %d order %d\n", which + 1, during, seen, order);
}

// Check the actual K and E bits and the high sequence returned by
// psynch, including handoffs left for a thread still in user space.
extern int __psynch_mutexwait(void *, uint32_t, uint32_t, uint64_t, uint32_t);
extern int __psynch_mutexdrop(void *, uint32_t, uint32_t, uint64_t, uint32_t);
extern int __psynch_cvclrprepost(void *, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);

static uint64_t raw[32][16];
static int slot, flags, answers[4];

static void *raw_wait(void *arg) {
	int i = (int)(uintptr_t)arg;
	armed = 1;
	int r = __psynch_mutexwait(raw[slot], answers[i], 0, 0, flags);
	answers[i] = r == -1 ? -errno : r;
	return NULL;
}

static void start(int i, int seq, int blocks) {
	answers[i] = seq;
	armed = 0;
	check(!pthread_create(&threads[i], NULL, raw_wait, (void *)(uintptr_t)i));
	if (blocks) waiting(i);
}

static void finish(int i, int interrupt) {
	if (interrupt) check(!pthread_kill(threads[i], SIGUSR1));
	check(!pthread_join(threads[i], NULL));
}

static void raw_order(int fit, int reverse, int drop) {
	int first = fit ? reverse : 0;
	int joined = 0;
	for (int k = 0; k < 3; k++) {
		if (k == drop) check(!__psynch_mutexdrop(raw[slot], 0x303, 0x100, 0, flags));
		if (k == 2) break;
		int i = reverse ^ k;
		start(i, 0x200 + 0x100 * i, k < drop || first != i);
		// Consume an earlier prepost before the second waiter can
		// change the high sequence or take a first-fit grant.
		if (k == 0 && drop == 0 && i == first) {
			finish(first, 0);
			joined = 1;
		}
	}
	if (!joined) finish(first, 0);
	check(!__psynch_mutexdrop(raw[slot], 0x303, 0x200, 0, flags));
	finish(1 - first, 0);
	printf("fit %d reverse %d unlock %d grants %x %x\n", fit, reverse, drop, answers[0], answers[1]);
	slot++;
}

static void raw_tests(void) {
	for (int fit = 0; fit < 2; fit++) {
		flags = fit ? 0xa0 : 0x60;
		for (int rev = 0; rev < 2; rev++)
			for (int drop = 0; drop < 3; drop++) raw_order(fit, rev, drop);
		start(0, 0x203, 1);
		start(1, 0x203, fit);
		finish(1, fit);
		finish(0, 1);
		printf("fit %d duplicate %d %d\n", fit, answers[0], answers[1]);
		slot++;
		for (int idx = 0; idx < 3; idx++) {
			for (int i = 0; i < 3; i++) start(i, 0x203 + 0x100 * i, 1);
			int blocks = fit || idx == 1;
			start(3, 0x203 + 0x100 * idx, blocks);
			finish(3, blocks);
			for (int i = 2; i >= 0; i--) finish(i, 1);
			printf("fit %d duplicate at %d result %d\n", fit, idx, answers[3]);
			slot++;
		}
		for (int j = 0; j < 4; j++) {
			check(!__psynch_mutexdrop(raw[slot], 0x303, 0x100, 0, flags));
			int how = flags | (j == 3 ? 0 : 0x2000);
			int r = __psynch_cvclrprepost(raw[slot], 0x200 + 0x100 * j, 0, 0, 0, 0, how);
			if (r == -1) r = -errno;
			int cleared = fit && (j == 1 || j == 2);
			start(0, 0x203, cleared);
			finish(0, cleared);
			printf("fit %d clear %d result %d wait %d\n", fit, j, r, answers[0]);
			slot++;
		}
	}
	// A fair-share grant in a new process must match exactly even
	// when a lower waiter is present or arrives after the unlock.
	flags = 0x60;
	for (int late = 0; late < 2; late++) {
		if (!late) start(0, 0x203, 1);
		check(!__psynch_mutexdrop(raw[slot], 0x303, 0x200, 0, flags));
		if (late) start(0, 0x203, 1);
		start(1, 0x303, 0);
		finish(1, 0);
		finish(0, 1);
		printf("stale late %d results %d %x\n", late, answers[0], answers[1]);
		slot++;
	}
}

int main(void) {
	setbuf(stdout, NULL);
	alarm(20);
	struct sigaction sa = {.sa_handler = handler, .sa_flags = SA_RESTART};
	check(!sigaction(SIGUSR1, &sa, NULL));
	int policies[] = {PTHREAD_MUTEX_POLICY_FAIRSHARE_NP, PTHREAD_MUTEX_POLICY_FIRSTFIT_NP};
	for (reader = -1; reader < 4; reader++) {
		for (int j = 0; j < (reader < 0 ? 2 : 1); j++)
			for (int i = -1; i < 3; i++)
				for (int h = 0; h <= (i >= 0); h++) trial(policies[j], i, h);
	}
	raw_tests();
	return 0;
}
