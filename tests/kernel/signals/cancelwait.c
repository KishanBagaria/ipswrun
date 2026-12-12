// Let the platform pthread library unwind a cancelled thread, including
// cleanup handlers and the result observed by pthread_join.
#include <fcntl.h>
#include <poll.h>
#include <semaphore.h>
#include <signal.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/select.h>
#include <unistd.h>

enum operation { reading, polling, selecting, sleeping, disabled, testing, condition, joining, signal_wait, suspended, semaphore };
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static pthread_t target;
static sem_t *sem;
static int ready[2], data[2], cleaned, passed;

static void *join_target(void *arg) {
	char byte;
	read(data[0], &byte, 1);
	return NULL;
}

static void unlock(void *arg) {
	if (pthread_mutex_unlock(&mutex)) abort();
}

static void cleanup(void *arg) {
	cleaned = 10 * cleaned + (int)(long)arg;
}

static void *worker(void *arg) {
	enum operation op = (enum operation)(long)arg;
	char byte;
	pthread_cleanup_push(cleanup, (void *)1);
	pthread_cleanup_push(cleanup, (void *)2);
	if (op == disabled) pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
	if (write(ready[1], "r", 1) != 1) abort();
	switch (op) {
	case reading:
		read(data[0], &byte, 1);
		break;
	case polling: {
		struct pollfd p = {.fd = data[0], .events = POLLIN};
		poll(&p, 1, 2000);
		break;
	}
	case selecting: {
		fd_set set;
		FD_ZERO(&set);
		FD_SET(data[0], &set);
		struct timeval limit = {2, 0};
		select(data[0] + 1, &set, NULL, NULL, &limit);
		break;
	}
	case sleeping:
		usleep(2000000);
		break;
	case disabled:
		if (read(data[0], &byte, 1) == 1) passed++;
		pthread_testcancel();
		passed++;
		pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL);
		pthread_testcancel();
		break;
	case signal_wait: {
		sigset_t signals;
		int sig;
		sigemptyset(&signals);
		sigaddset(&signals, SIGUSR1);
		sigwait(&signals, &sig);
		break;
	}
	case suspended: {
		sigset_t mask;
		sigemptyset(&mask);
		sigsuspend(&mask);
		break;
	}
	case semaphore:
		sem_wait(sem);
		break;
	case condition:
		pthread_mutex_lock(&mutex);
		pthread_cleanup_push(unlock, NULL);
		pthread_cond_wait(&cond, &mutex);
		pthread_cleanup_pop(1);
		break;
	case joining:
		pthread_join(target, NULL);
		break;
	case testing:
		for (;;) pthread_testcancel();
	}
	passed += 10;
	pthread_cleanup_pop(0);
	pthread_cleanup_pop(0);
	return NULL;
}

static void run(enum operation op, const char *name) {
	pthread_t t;
	void *result;
	char byte;
	cleaned = passed = 0;
	if (pipe(ready) || pipe(data)) exit(1);
	if (op == joining && pthread_create(&target, NULL, join_target, NULL)) exit(1);
	if (pthread_create(&t, NULL, worker, (void *)(long)op)) exit(1);
	if (read(ready[0], &byte, 1) != 1) exit(1);
	usleep(10000);
	int cancel = pthread_cancel(t);
	if (op == disabled && write(data[1], "x", 1) != 1) exit(1);
	int join = pthread_join(t, &result);
	if (op == joining && (write(data[1], "x", 1) != 1 || pthread_join(target, NULL))) exit(1);
	if (op == condition && (pthread_mutex_trylock(&mutex) || pthread_mutex_unlock(&mutex))) exit(1);
	printf("%s: cancel %d join %d cancelled %d cleanup %d passed %d\n", name, cancel, join,
	       !join && result == PTHREAD_CANCELED, cleaned, passed);
	close(ready[0]); close(ready[1]);
	close(data[0]); close(data[1]);
}

int main(void) {
	setbuf(stdout, NULL);
	alarm(10);
	run(reading, "read");
	run(polling, "poll");
	run(selecting, "select");
	run(sleeping, "sleep");
	run(disabled, "disabled");
	run(testing, "testcancel");
	run(condition, "condition");
	run(joining, "join");
	run(signal_wait, "sigwait");
	run(suspended, "sigsuspend");
	char name[32];
	snprintf(name, sizeof name, "/cancel.%d", getpid());
	sem = sem_open(name, O_CREAT | O_EXCL, 0600, 0);
	if (sem == SEM_FAILED || sem_unlink(name)) return 1;
	run(semaphore, "semaphore");
	if (sem_close(sem)) return 1;
	alarm(0);
	return 0;
}
