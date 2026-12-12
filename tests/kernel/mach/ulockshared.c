// A shared ulock is identified by the backing object and offset. Private
// waits on the same address and shared waits of a different width cannot
// accidentally wake it.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static int ready[2], waited;
static uint64_t *word, *alias;

static int call(int n, int op, uint64_t *at, uint64_t value) {
	int r = syscall(n, op, at, value, 1000000);
	return r == -1 ? errno : r;
}

static void *worker(void *arg) {
	if (write(ready[1], "x", 1) != 1) abort();
	waited = call(515, (int)(long)arg, word, 7);
	return NULL;
}

static void run(int op, int other) {
	pthread_t t;
	char byte;
	if (pthread_create(&t, NULL, worker, (void *)(long)op) || read(ready[0], &byte, 1) != 1) exit(1);
	for (int i = 0; i < 100 && call(515, op, alias, 8) != 1; i++) usleep(1000);
	int private = call(516, 1, word, 0);
	int offset = call(516, op, alias+1, 0);
	int conflict = call(515, other, alias, 8);
	int wrong = call(516, other, alias, 0);
	int wake = call(516, op, alias, 0);
	if (pthread_join(t, NULL)) exit(1);
	printf("%d: private %d offset %d conflict %d wrong %d wake %d waited %d\n",
	       op, private, offset, conflict, wrong, wake, waited);
}

int main(void) {
	char name[32];
	snprintf(name, sizeof name, "/ulock.%d", getpid());
	int fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
	size_t length = getpagesize();
	if (fd < 0 || shm_unlink(name) || ftruncate(fd, length) || pipe(ready)) return 1;
	word = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	alias = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (word == MAP_FAILED || alias == MAP_FAILED || close(fd)) return 1;
	*word = 7;
	if (*(volatile uint64_t *)alias != 7) return 1;
	pid_t child = fork();
	if (child < 0) return 1;
	if (!child) {
		if (*(volatile uint64_t *)word != 7) _exit(1); // fault in the page before XNU’s atomic copyin
		_exit(call(515, 3, word, 7));
	}
	for (int i = 0; i < 100 && call(515, 3, alias, 8) != 1; i++) usleep(1000);
	int wake = call(516, 3, alias, 0), status;
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) return 1;
	printf("child: wake %d waited %d\n", wake, WEXITSTATUS(status));
	run(3, 6);
	run(6, 3);
	return 0;
}
