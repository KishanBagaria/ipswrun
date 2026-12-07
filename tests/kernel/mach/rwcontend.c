// Read-write locks many threads contend for, as daemons contend for libc's lock of the time
// zone: readers and writers on several threads take one lock over and over, none ever finding
// a writer beside another holder, and every thread finishes; and threads that read the time
// zone while another sets it again. It prints the same natively on a Mac as under ipswrun,
// with one processor or several.
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

enum { threads = 8, rounds = 20000 };
static pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
static atomic_int readers, writers, wrong;
static long done[threads];

static void *contend(void *arg) {
	long me = (long)arg;
	for (int i = 0; i < rounds; i++) {
		if ((i + me) % 7 == 0) {
			pthread_rwlock_wrlock(&lock);
			if (atomic_fetch_add(&writers, 1) != 0 || atomic_load(&readers) != 0) atomic_fetch_add(&wrong, 1);
			atomic_fetch_sub(&writers, 1);
		} else {
			pthread_rwlock_rdlock(&lock);
			atomic_fetch_add(&readers, 1);
			if (atomic_load(&writers) != 0) atomic_fetch_add(&wrong, 1);
			atomic_fetch_sub(&readers, 1);
		}
		pthread_rwlock_unlock(&lock);
		done[me]++;
	}
	return NULL;
}

static void *zone(void *arg) {
	time_t now = 1700000000;
	struct tm tm;
	for (int i = 0; i < rounds / 10; i++) {
		if ((long)arg == 0 && i % 50 == 0) tzset();
		localtime_r(&now, &tm);
	}
	return NULL;
}

int main(void) {
	pthread_t t[threads];
	for (long i = 0; i < threads; i++) pthread_create(&t[i], NULL, contend, (void *)i);
	for (int i = 0; i < threads; i++) pthread_join(t[i], NULL);
	long total = 0;
	for (int i = 0; i < threads; i++) total += done[i];
	printf("contended: %ld of %d rounds, a writer beside another holder %d times\n", total, threads * rounds, atomic_load(&wrong));
	for (long i = 0; i < threads; i++) pthread_create(&t[i], NULL, zone, (void *)i);
	for (int i = 0; i < threads; i++) pthread_join(t[i], NULL);
	printf("time zone: read on %d threads while one set it again\n", threads);
	return 0;
}
