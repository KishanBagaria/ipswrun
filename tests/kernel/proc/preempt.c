// A thread that computes and never waits does not keep the others from running: its parent
// wakes from a sleep and ends it, a signal reaches its handler, another thread sets what it
// spins on, and another process gets its work done beside it. It says what happened and
// never how long it took. It prints the same natively on a Mac as under ipswrun.
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile int flag;
static int told[2];

static void handler(int sig) {
	(void)sig;
	write(told[1], "told", 4);
	_exit(0);
}

static void *spinner(void *arg) {
	(void)arg;
	unsigned long turns = 0;
	while (!flag)
		turns++;
	return (void *)(long)(turns > 0);
}

// timed waits in kevent for a timer and nothing else, and then sets what the first thread
// spins on.
static void *timed(void *arg) {
	(void)arg;
	int k = kqueue();
	struct kevent e;
	EV_SET(&e, 1, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0, 100, 0);
	kevent(k, &e, 1, NULL, 0, NULL);
	kevent(k, NULL, 0, &e, 1, NULL);
	close(k);
	flag = 1;
	return NULL;
}

static const char *ending(pid_t child) {
	static char text[4][48];
	static int next;
	char *t = text[next++ % 4];
	int status;
	waitpid(child, &status, 0);
	if (WIFSIGNALED(status))
		snprintf(t, 48, "ended by signal %d", WTERMSIG(status));
	else
		snprintf(t, 48, "ended with %d", WEXITSTATUS(status));
	return t;
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	pid_t child = fork();
	if (!child)
		for (;;)
			;
	usleep(300000);
	kill(child, SIGTERM);
	printf("a copy that computes for good, sent SIGTERM by its parent after a sleep: %s\n", ending(child));

	child = fork();
	if (!child) {
		sigset_t none;
		sigemptyset(&none);
		for (;;)
			sigprocmask(SIG_BLOCK, &none, NULL);
	}
	usleep(300000);
	kill(child, SIGTERM);
	printf("one that asks the kernel something every time round: %s\n", ending(child));

	pipe(told);
	child = fork();
	if (!child) {
		signal(SIGUSR1, handler);
		close(told[0]);
		for (;;)
			;
	}
	close(told[1]);
	usleep(300000);
	kill(child, SIGUSR1);
	char text[8] = "";
	ssize_t n = read(told[0], text, 4);
	printf("one that catches a signal: its handler says \"%.*s\"; it %s\n", (int)(n > 0 ? n : 0), text, ending(child));

	pthread_t thread;
	pthread_create(&thread, NULL, spinner, NULL);
	usleep(200000);
	flag = 1;
	void *spun;
	pthread_join(thread, &spun);
	printf("a thread that spins on what another sets after a sleep: it spun and came back: %d\n", spun != NULL);

	flag = 0;
	pthread_create(&thread, NULL, timed, NULL);
	unsigned long turns = 0;
	while (!flag)
		turns++;
	pthread_join(thread, NULL);
	printf("spinning on what a thread sets once a kqueue's timer has come: it came back: %d\n", turns > 0);

	int work[2];
	pipe(work);
	pid_t busy = fork();
	if (!busy)
		for (;;)
			;
	child = fork();
	if (!child) {
		close(work[0]);
		usleep(100000);
		unsigned long sum = 0;
		for (unsigned long i = 1; i <= 2000000; i++)
			sum += i;
		char line[40];
		write(work[1], line, snprintf(line, sizeof line, "%lu", sum));
		_exit(0);
	}
	close(work[1]);
	char got[40] = "";
	n = read(work[0], got, sizeof got - 1);
	printf("beside one that computes for good, another sleeps, sums and says: %s; it %s", got, ending(child));
	kill(busy, SIGKILL);
	printf("; the first is then %s\n", ending(busy));
	return 0;
}
