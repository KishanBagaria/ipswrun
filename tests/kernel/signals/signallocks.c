// A caught signal reaches the waiter before another thread releases the
// lock. The pthread library decides which kernel waits to retry.
#include <errno.h>
#include <mach/mach.h>
#include <os/lock.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#define check(e) do { if (!(e)) { fprintf(stderr, "failed %s at %d\n", #e, __LINE__); exit(1); } } while (0)
extern int __psynch_cvwait(void *, uint64_t, uint32_t, void *, uint64_t, uint32_t, int64_t, int32_t);
extern int __psynch_mutexwait(void *, uint32_t, uint32_t, uint64_t, uint32_t);

enum { normal, fair, first, unfair, reader, writer, cv, cv_fair, raw_mutex, raw_cv, ulock, ulock2 };
static const char *names[] = {"normal", "fair", "first", "unfair", "reader", "writer", "cond", "cond-fair",
    "mutexwait", "cvwait", "ulock", "ulock2"};
static _Atomic int ready, caught, completed, held;
static int op, variant, answer, error;
static pthread_mutex_t mutex;
static pthread_cond_t condition;
static pthread_rwlock_t rw;
static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
static uint64_t word;
static uint64_t raw[24][16];
static int index_of_raw;

static void handler(int n) {
	caught++;
	// In one variant the owner releases the lock during this handler.
	while (held) {}
}

static void *worker(void *arg) {
	if (op == cv || op == cv_fair) check(!pthread_mutex_lock(&mutex));
	ready = 1;
	errno = 0;
	int r = 0;
	switch (op) {
	case normal: case fair: case first:
		r = pthread_mutex_lock(&mutex);
		break;
	case unfair:
		os_unfair_lock_lock(&lock);
		break;
	case reader:
		r = pthread_rwlock_rdlock(&rw);
		break;
	case writer:
		r = pthread_rwlock_wrlock(&rw);
		break;
	case cv: case cv_fair:
		r = pthread_cond_wait(&condition, &mutex);
		break;
	case raw_mutex:
		r = __psynch_mutexwait(raw[index_of_raw++], 0x203, 0, 0, 0);
		break;
	case raw_cv:
		r = __psynch_cvwait(raw[index_of_raw++], variant ? 0x200 : 0x100, 0, NULL, 0, 0, 2, 0);
		break;
	case ulock: case ulock2:
		r = syscall(op == ulock ? 515 : 544, 1 | (variant ? 0x1000000 : 0), &word, 0, 0, 0);
		break;
	}
	answer = r;
	error = r == -1 ? errno : 0;
	completed = 1;
	if (op <= first || op == cv || op == cv_fair) check(!pthread_mutex_unlock(&mutex));
	if (op == unfair) os_unfair_lock_unlock(&lock);
	if (op == reader || op == writer) check(!pthread_rwlock_unlock(&rw));
	return NULL;
}

static void sleeping(pthread_t t) {
	for (int i = 0; i < 500; i++) {
		usleep(1000);
		if (!ready) continue;
		if (completed) break;
		thread_basic_info_data_t info;
		mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
		check(!thread_info(pthread_mach_thread_np(t), THREAD_BASIC_INFO, (thread_info_t)&info, &count));
		if (info.run_state == TH_STATE_WAITING) return;
	}
	fprintf(stderr, "%s failed to sleep, result %d errno %d\n", names[op], answer, error);
	exit(2);
}

static void run(int restart) {
	struct sigaction sa = {.sa_handler = handler, .sa_flags = restart ? SA_RESTART : 0};
	check(!sigaction(SIGUSR1, &sa, NULL));
	ready = caught = completed = 0;
	held = variant && op < raw_mutex;
	answer = error = 0;
	if (op <= first || op == cv || op == cv_fair) {
		pthread_mutexattr_t attr;
		check(!pthread_mutexattr_init(&attr));
		if (op == fair || op == cv_fair) check(!pthread_mutexattr_setpolicy_np(&attr, PTHREAD_MUTEX_POLICY_FAIRSHARE_NP));
		if (op == first) check(!pthread_mutexattr_setpolicy_np(&attr, PTHREAD_MUTEX_POLICY_FIRSTFIT_NP));
		check(!pthread_mutex_init(&mutex, &attr));
		check(!pthread_mutexattr_destroy(&attr));
		if (op <= first) check(!pthread_mutex_lock(&mutex));
		else check(!pthread_cond_init(&condition, NULL));
	}
	if (op == unfair) os_unfair_lock_lock(&lock);
	if (op == reader || op == writer) {
		check(!pthread_rwlock_init(&rw, NULL));
		check(!pthread_rwlock_wrlock(&rw));
	}
	pthread_t t;
	check(!pthread_create(&t, NULL, worker, NULL));
	sleeping(t);
	if (op == cv || op == cv_fair) check(!pthread_mutex_lock(&mutex));
	check(!pthread_kill(t, SIGUSR1));
	for (int i = 0; i < 300 && !caught; i++) usleep(1000);
	int early = caught;
	if (op < raw_mutex && !held && early) sleeping(t);
	int before = completed;
	if (op <= first || op == cv || op == cv_fair) check(!pthread_mutex_unlock(&mutex));
	if (op == unfair) os_unfair_lock_unlock(&lock);
	if (op == reader || op == writer) check(!pthread_rwlock_unlock(&rw));
	held = 0;
	if (!early && (op == cv || op == cv_fair)) check(!pthread_cond_signal(&condition));
	check(!pthread_join(t, NULL));
	if (op <= first || op == cv || op == cv_fair) {
		check(!pthread_mutex_trylock(&mutex));
		check(!pthread_mutex_unlock(&mutex));
		check(!pthread_mutex_destroy(&mutex));
		if (op >= cv) check(!pthread_cond_destroy(&condition));
	}
	if (op == reader || op == writer) {
		check(!pthread_rwlock_trywrlock(&rw));
		check(!pthread_rwlock_unlock(&rw));
		check(!pthread_rwlock_destroy(&rw));
	}
	printf("%s restart %d variant %d caught %d/%d result %d errno %d", names[op], restart, variant, early, caught, answer, error);
	if (op < raw_mutex) printf(" acquired early %d", before);
	printf("\n");
}

// The last wait to finish sees ECVCLEARED even if its own sequence
// number is lower. Neither timeout nor interruption grants the lock.
static int errors[2];
static void *paired(void *arg) {
	int i = (int)(uintptr_t)arg;
	ready = 1;
	int r = __psynch_cvwait(raw[index_of_raw], (i + 1) * 0x100, 0, NULL, 0, 0, 2, 0);
	errors[i] = r == -1 ? errno : 0;
	return NULL;
}

static void sequences(void) {
	for (int i = 0; i < 2; i++, index_of_raw++) {
		pthread_t t[2];
		completed = caught = 0;
		for (int j = 0; j < 2; j++) {
			ready = 0;
			check(!pthread_create(&t[j], NULL, paired, (void *)(uintptr_t)j));
			sleeping(t[j]);
		}
		for (int j = 0; j < 2; j++) {
			check(!pthread_kill(t[i ^ j], SIGUSR1));
			check(!pthread_join(t[i ^ j], NULL));
		}
		printf("cvwait first %d caught %d errno %d %d\n", i, caught, errors[0], errors[1]);
	}
	uint64_t ls[] = {0x100, 0x200, 0x10000000200, 0x10100000200, 0x10000000100, 0, 0xffffffff00000000};
	for (int i = 0; i < sizeof ls / sizeof ls[0]; i++) {
		int r = __psynch_cvwait(raw[index_of_raw++], ls[i], 0, NULL, 0, 0, 0, 5000000);
		printf("cvwait timed %llx result %d errno %d\n", ls[i], r, r == -1 ? errno : 0);
	}
}

int main(void) {
	setbuf(stdout, NULL);
	alarm(30);
	for (op = normal; op <= ulock2; op++)
		for (variant = 0; variant < (op == raw_mutex ? 1 : 2); variant++)
			for (int r = 0; r <= 1; r++) run(r);
	op = raw_cv;
	sequences();
	return 0;
}
