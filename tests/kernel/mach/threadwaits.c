// What the kernel says a thread does (thread_info) that waits for a lock, for another thread to
// end, or, one of a work queue's, for work. It prints the same natively on a Mac as under ipswrun.
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <os/lock.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static os_unfair_lock word = OS_UNFAIR_LOCK_INIT;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_rwlock_t both = PTHREAD_RWLOCK_INITIALIZER;
static pthread_t sleeper;

static void *sleeps(void *unused) {
	sleep(60);
	return NULL;
}

static void *waits(void *what) {
	pthread_setname_np(what);
	if (!strcmp(what, "a lock word"))
		os_unfair_lock_lock(&word);
	else if (!strcmp(what, "a mutex"))
		pthread_mutex_lock(&mutex);
	else if (!strcmp(what, "a read-write lock, to write"))
		pthread_rwlock_wrlock(&both);
	else if (!strcmp(what, "a read-write lock, to read"))
		pthread_rwlock_rdlock(&both);
	else
		pthread_join(sleeper, NULL);
	return NULL;
}

static void say(const char *what, thread_t thread) {
	struct thread_basic_info basic;
	struct thread_extended_info more;
	mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
	kern_return_t r = thread_info(thread, THREAD_BASIC_INFO, (thread_info_t)&basic, &count);
	count = THREAD_EXTENDED_INFO_COUNT;
	kern_return_t s = thread_info(thread, THREAD_EXTENDED_INFO, (thread_info_t)&more, &count);
	if (r || s)
		printf("one that waits for %s: %d, %d\n", what, r, s);
	else
		printf("one that waits for %s: state %d, flags %#x; at length state %d, flags %#x\n", what, basic.run_state, basic.flags, more.pth_run_state, more.pth_flags);
}

int main(void) {
	static char *const whats[] = {"a lock word", "a mutex", "a read-write lock, to write", "a read-write lock, to read", "a thread to end"};
	os_unfair_lock_lock(&word);
	pthread_mutex_lock(&mutex);
	pthread_rwlock_wrlock(&both);
	pthread_create(&sleeper, NULL, sleeps, NULL);
	pthread_t threads[5];
	for (int i = 0; i < 5; i++)
		pthread_create(&threads[i], NULL, waits, whats[i]);
	static thread_t worker;
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
		worker = mach_thread_self();
	});
	usleep(300000); // each waits by now, and the worker has nothing more to do
	for (int i = 0; i < 5; i++)
		say(whats[i], pthread_mach_thread_np(threads[i]));
	say("work", worker);
	return 0;
}
