// execve from a process that has more than one thread: the program takes the place of all of
// them, whichever thread asks and whatever the others are doing (computing, asleep, waiting
// for a lock, for a pipe, for a signal). It says how each such process ended, as its parent
// sees it. It prints the same natively on a Mac as under ipswrun.
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int ends[2];
static volatile unsigned long work;
static char *self;

static void *computes(void *arg) {
	for (;;)
		work = work * 6364136223846793005ull + 1;
	return NULL;
}
static void *sleeps(void *arg) {
	for (;;)
		usleep(1000);
	return NULL;
}
static void *locks(void *arg) {
	pthread_mutex_lock(&lock);
	return NULL;
}
static void *reads(void *arg) {
	char c;
	read(ends[0], &c, 1);
	return NULL;
}
static void *sigwaits(void *arg) {
	sigset_t set;
	int sig;
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	sigwait(&set, &sig);
	return NULL;
}
static void *becomes(void *arg) {
	execl(self, self, "became", (char *)arg, NULL);
	return NULL;
}

static void ended(const char *what, pid_t child) {
	int status;
	waitpid(child, &status, 0);
	if (WIFSIGNALED(status))
		printf("%s: ended by signal %d\n", what, WTERMSIG(status));
	else
		printf("%s: ended with %d\n", what, WEXITSTATUS(status));
}

int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IONBF, 0);
	self = argv[0];
	if (argc > 2 && !strcmp(argv[1], "became")) {
		printf("  the program it became, with %s\n", argv[2]);
		return 7;
	}
	static const struct {
		const char *what;
		void *(*does)(void *);
	} others[] = {{"a thread that computes", computes}, {"a thread that sleeps again and again", sleeps}, {"a thread that waits for a lock the first holds", locks}, {"a thread that waits to read a pipe", reads}, {"a thread that waits for a signal", sigwaits}};
	pipe(ends);
	sigset_t set;
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	sigprocmask(SIG_BLOCK, &set, NULL);
	for (int i = 0; i < 5; i++) {
		pid_t child = fork();
		if (!child) {
			pthread_t thread;
			pthread_mutex_lock(&lock);
			pthread_create(&thread, NULL, others[i].does, NULL);
			usleep(20000); // so that it is doing what it does
			execl(self, self, "became", others[i].what, NULL);
			_exit(9);
		}
		ended(others[i].what, child);
	}
	pid_t child = fork();
	if (!child) {
		pthread_t thread;
		for (int i = 0; i < 5; i++)
			pthread_create(&thread, NULL, others[i].does, NULL);
		pthread_create(&thread, NULL, becomes, "all five, and asked by a sixth while the first waits for it to end");
		pthread_join(thread, NULL);
		_exit(9);
	}
	ended("all five and a sixth that asks", child);
	return 0;
}
