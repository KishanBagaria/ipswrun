// sigwait: a thread that has blocked a signal and waits to be handed it, where the signal
// comes from a timer of the clock's time (alarm, setitimer), from another process, from the
// process itself before the wait begins, and where several threads could have it. It says
// which signal each wait was handed and never how long anything took. It prints the same
// natively on a Mac as under ipswrun.
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t handled;
static void handler(int sig) { handled = sig; }

static int waits(sigset_t *set) {
	int sig = -1;
	int r = sigwait(set, &sig);
	return r ? -r : sig;
}

static void *waiter(void *arg) {
	sigset_t set;
	sigemptyset(&set);
	sigaddset(&set, SIGUSR2);
	*(int *)arg = waits(&set);
	return NULL;
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	sigset_t set, pending;
	sigemptyset(&set);
	sigaddset(&set, SIGALRM);
	sigaddset(&set, SIGUSR1);
	sigaddset(&set, SIGUSR2);
	sigprocmask(SIG_BLOCK, &set, NULL);
	struct sigaction sa = {.sa_handler = handler};
	sigaction(SIGALRM, &sa, NULL);
	sigaction(SIGUSR1, &sa, NULL);

	sigset_t alarmed;
	sigemptyset(&alarmed);
	sigaddset(&alarmed, SIGALRM);
	alarm(1);
	printf("blocked, with a handler, after alarm(1): sigwait is handed %d; the handler ran: %d", waits(&alarmed), handled != 0);
	sigpending(&pending);
	printf("; still pending: %d\n", sigismember(&pending, SIGALRM));

	struct itimerval t = {{0, 0}, {0, 50000}};
	setitimer(ITIMER_REAL, &t, NULL);
	printf("after setitimer of a twentieth of a second: handed %d\n", waits(&alarmed));

	struct itimerval again = {{0, 20000}, {0, 20000}};
	setitimer(ITIMER_REAL, &again, NULL);
	int a = waits(&alarmed), b = waits(&alarmed), c = waits(&alarmed);
	struct itimerval off = {{0, 0}, {0, 0}};
	setitimer(ITIMER_REAL, &off, NULL);
	printf("of a timer that comes again and again, three waits: %d %d %d\n", a, b, c);
	sigpending(&pending);
	if (sigismember(&pending, SIGALRM)) // one that came after the third and before the timer was stopped
		waits(&alarmed);

	raise(SIGUSR1);
	sigpending(&pending);
	sigset_t usr;
	sigemptyset(&usr);
	sigaddset(&usr, SIGUSR1);
	printf("raised before the wait: pending %d, handed %d", sigismember(&pending, SIGUSR1), waits(&usr));
	sigpending(&pending);
	printf(", pending after %d, the handler ran: %d\n", sigismember(&pending, SIGUSR1), handled == SIGUSR1);

	pid_t child = fork();
	if (!child) {
		kill(getppid(), SIGUSR1);
		_exit(0);
	}
	printf("sent by a copy of the process: handed %d", waits(&usr));
	waitpid(child, NULL, 0);
	printf("\n");

	sigset_t both;
	sigemptyset(&both);
	sigaddset(&both, SIGUSR1);
	sigaddset(&both, SIGALRM);
	raise(SIGALRM);
	raise(SIGUSR1);
	a = waits(&both), b = waits(&both);
	printf("two raised, waited for together: %d then %d\n", a, b);

	sigset_t none;
	sigemptyset(&none);
	int sig = -1;
	alarm(1);
	int r = sigwait(&none, &sig);
	printf("a wait for no signal at all: %s", r ? strerror(r) : "handed one");
	if (!r)
		printf(" (%d)", sig);
	alarm(0);
	sigpending(&pending);
	if (sigismember(&pending, SIGALRM))
		waits(&alarmed);
	printf("\n");

	// A thread that waits for one the first thread has blocked too.
	int got = 0;
	pthread_t thread;
	pthread_create(&thread, NULL, waiter, &got);
	usleep(100000);
	kill(getpid(), SIGUSR2);
	pthread_join(thread, NULL);
	sigpending(&pending);
	printf("a thread waits, and the process is sent the signal: the thread is handed %d; still pending: %d\n", got, sigismember(&pending, SIGUSR2));

	// Not blocked, with a handler: the wait and the handler.
	sigprocmask(SIG_UNBLOCK, &alarmed, NULL);
	handled = 0;
	alarm(1);
	sig = -1;
	r = sigwait(&alarmed, &sig);
	printf("not blocked, with a handler, after alarm(1): %s, handed %d, the handler ran: %d\n", r ? strerror(r) : "done", sig, handled != 0);
	return 0;
}
