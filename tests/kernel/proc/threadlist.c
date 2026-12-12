// Compare the two proc_pidinfo thread lists with Mach's identifiers and handles.
#include <errno.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

int proc_pidinfo(int, int, uint64_t, void *, int);
enum { PROC_PIDLISTTHREADS = 6, PROC_PIDLISTTHREADIDS = 28 };

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int ready, done;

static void *worker(void *arg) {
	pthread_mutex_lock(&lock);
	ready = 1;
	pthread_cond_signal(&cv);
	while (!done)
		pthread_cond_wait(&cv, &lock);
	pthread_mutex_unlock(&lock);
	return NULL;
}

static int identify(pthread_t t, thread_identifier_info_data_t *info) {
	mach_msg_type_number_t count = THREAD_IDENTIFIER_INFO_COUNT;
	return thread_info(pthread_mach_thread_np(t), THREAD_IDENTIFIER_INFO, (thread_info_t)info, &count);
}

static void request(int pid, int flavor, void *buf, int size) {
	errno = 0;
	int bytes = proc_pidinfo(pid, flavor, 0, buf, size);
	printf(" %d/%d", bytes, errno);
}

static void check(int flavor, uint64_t main, uint64_t other) {
	uint64_t buf[3] = {0, 0, UINT64_MAX};
	int bytes = proc_pidinfo(getpid(), flavor, 1, buf, sizeof buf);
	printf("flavor %d bytes %d main %d worker %d untouched %d\n", flavor, bytes,
	    buf[0] == main, buf[1] == other, buf[2] == UINT64_MAX);
	buf[0] = buf[1] = UINT64_MAX;
	bytes = proc_pidinfo(getpid(), flavor, 0, buf, 15);
	printf("15 bytes returned %d main %d untouched %d\n", bytes, buf[0] == main, buf[1] == UINT64_MAX);
	printf("bytes/errno for null size 0 and 8, short, missing short, missing, kernel and launchd");
	request(getpid(), flavor, NULL, 0);
	request(getpid(), flavor, NULL, 8);
	request(getpid(), flavor, buf, 7);
	request(99999999, flavor, buf, 7);
	request(99999999, flavor, buf, 8);
	request(0, flavor, NULL, 8);
	request(1, flavor, NULL, 8);
	putchar('\n');
}

int main(void) {
	pthread_t t;
	thread_identifier_info_data_t self, other;
	pthread_mutex_lock(&lock);
	if (pthread_create(&t, NULL, worker, NULL))
		return 1;
	while (!ready)
		pthread_cond_wait(&cv, &lock);
	if (identify(pthread_self(), &self) || identify(t, &other))
		return 1;
	check(PROC_PIDLISTTHREADS, self.thread_handle, other.thread_handle);
	check(PROC_PIDLISTTHREADIDS, self.thread_id, other.thread_id);
	done = 1;
	pthread_cond_signal(&cv);
	pthread_mutex_unlock(&lock);
	return pthread_join(t, NULL);
}
