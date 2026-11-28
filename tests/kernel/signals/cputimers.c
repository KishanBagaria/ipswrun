// The timers of the time a process runs (setitimer's ITIMER_VIRTUAL and ITIMER_PROF) and the
// limit on that time (RLIMIT_CPU): their signals come to a process as it computes, asking the
// kernel nothing, which is what they are for. It says that each came and never how long
// anything took. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <spawn.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t came[32];
static volatile uint64_t work;

static void note(int sig) { came[sig]++; }

static double now(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

// computes goes on computing until a signal has come so many times, or for so long at most.
static int computes(int sig, int times, double most) {
	double until = now() + most;
	while (came[sig] < times && now() < until)
		for (int i = 0; i < 20000; i++)
			work = work * 6364136223846793005ull + 1442695040888963407ull;
	return came[sig] >= times;
}

static void *summing(void *arg) {
	uint64_t sum = 0;
	for (uint64_t i = 1; i <= 3000000; i++)
		sum += i * i;
	*(uint64_t *)arg = sum;
	return NULL;
}

static long micros(struct timeval t) { return t.tv_sec * 1000000L + t.tv_usec; }

static void set(int which, long value, long interval) {
	struct itimerval t = {{interval / 1000000, interval % 1000000}, {value / 1000000, value % 1000000}};
	setitimer(which, &t, NULL);
}

static const char *ending(int status) {
	static char text[4][48];
	static int next;
	char *t = text[next++ % 4];
	if (WIFSIGNALED(status))
		snprintf(t, 48, "ended by signal %d", WTERMSIG(status));
	else
		snprintf(t, 48, "ended with %d", WEXITSTATUS(status));
	return t;
}

static void one(const char *name, int which, int sig) {
	struct itimerval t;
	came[sig] = 0;
	set(which, 20000, 0);
	int told = computes(sig, 1, 5);
	getitimer(which, &t);
	printf("%s, once: its signal came while the process computed: %d; once: %d; it is then not set: %d %d\n", name, told, came[sig] == 1, micros(t.it_value) == 0, micros(t.it_interval) == 0);

	came[sig] = 0;
	set(which, 10000, 10000);
	told = computes(sig, 3, 5);
	getitimer(which, &t);
	struct itimerval off = {{0, 0}, {0, 0}}, old;
	setitimer(which, &off, &old);
	int after = came[sig];
	computes(sig, after + 1, 0.05);
	printf("%s, again and again: it came three times: %d; it says its interval: %ld, and what is left is some of it: %d; what it was when set to nothing, likewise: %ld %d; set to nothing it comes no more: %d\n", name, told,
	       micros(t.it_interval), micros(t.it_value) > 0 && micros(t.it_value) <= 10000, micros(old.it_interval), micros(old.it_value) > 0 && micros(old.it_value) <= 10000, came[sig] == after);

	came[sig] = 0;
	set(which, 1000000, 0);
	computes(sig, 1, 0.1);
	getitimer(which, &t);
	printf("%s, of a second, after a tenth of one computing: not come: %d; less is left than a second: %d, and more than half: %d\n", name, came[sig] == 0, micros(t.it_value) < 1000000, micros(t.it_value) > 500000);
	set(which, 0, 0);
}

int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc > 1 && !strcmp(argv[1], "became")) {
		// What a program has of the timers of the one that became it.
		struct itimerval v, p;
		getitimer(ITIMER_VIRTUAL, &v);
		getitimer(ITIMER_PROF, &p);
		printf("the program it becomes has the timer of the time it computes: %d, with its interval: %ld; and the other, which was not set: %d\n", micros(v.it_value) > 0, micros(v.it_interval), micros(p.it_value) > 0);
		computes(0, 1, 5); // until its signal, which nothing here catches
		return 7;
	}
	if (argc > 1 && !strcmp(argv[1], "computes")) {
		computes(0, 1, 10);
		return 7;
	}
	struct sigaction sa = {.sa_handler = note};
	sigaction(SIGVTALRM, &sa, NULL);
	sigaction(SIGPROF, &sa, NULL);
	sigaction(SIGXCPU, &sa, NULL);

	computes(0, 1, 0.02); // so that what computes has been run before any timer is set
	one("the timer of the time it computes", ITIMER_VIRTUAL, SIGVTALRM);
	one("the timer of the time it runs", ITIMER_PROF, SIGPROF);

	// Asleep, a process uses none of its time.
	struct itimerval t;
	came[SIGVTALRM] = came[SIGPROF] = 0;
	set(ITIMER_VIRTUAL, 30000, 0);
	set(ITIMER_PROF, 30000, 0);
	usleep(200000);
	getitimer(ITIMER_VIRTUAL, &t);
	printf("asleep for longer than both are set for: neither came: %d %d; of the first most is left: %d", came[SIGVTALRM] == 0, came[SIGPROF] == 0, micros(t.it_value) > 15000);
	printf("; computing, both come: %d %d\n", computes(SIGVTALRM, 1, 5), computes(SIGPROF, 1, 5));

	// A time that is no time.
	struct itimerval bad = {{0, 0}, {0, 1000000}};
	int r = setitimer(ITIMER_VIRTUAL, &bad, NULL);
	printf("set to a million millionths of a second: %s; a timer there is not (3): ", r ? strerror(errno) : "done");
	r = setitimer(3, &bad, NULL);
	printf("%s\n", r ? strerror(errno) : "done");

	struct itimerval big = {{0, 0}, {100000001, 0}}, was;
	memset(&was, 0x55, sizeof was);
	set(ITIMER_VIRTUAL, 3000000, 0);
	r = setitimer(ITIMER_VIRTUAL, &big, &was);
	printf("set to more than a hundred million seconds: %s; what it was is said all the same, three seconds or a little less: %d\n", r ? strerror(errno) : "done", micros(was.it_value) > 2900000 && micros(was.it_value) <= 3000000);
	big.it_value.tv_sec = 100000000;
	r = setitimer(ITIMER_VIRTUAL, &big, NULL);
	getitimer(ITIMER_VIRTUAL, &was);
	printf("to a hundred million: %s; read at once it says that many seconds, or a little less: %d\n", r ? strerror(errno) : "done", micros(was.it_value) > 99999999L * 1000000 && micros(was.it_value) <= 100000000L * 1000000);
	set(ITIMER_VIRTUAL, 2123456, 0);
	getitimer(ITIMER_VIRTUAL, &was);
	printf("set to 2123456 millionths and read at once: that or a little less: %d\n", micros(was.it_value) > 2100000 && micros(was.it_value) <= 2123456);
	set(ITIMER_VIRTUAL, 0, 7000000);
	getitimer(ITIMER_VIRTUAL, &was);
	printf("set to nothing, again every seven seconds: it says %ld and %ld", micros(was.it_value), micros(was.it_interval));
	set(ITIMER_REAL, 0, 7000000);
	getitimer(ITIMER_REAL, &was);
	printf("; the timer of the clock's time likewise: %ld and %ld\n", micros(was.it_value), micros(was.it_interval));
	set(ITIMER_VIRTUAL, 0, 0);
	set(ITIMER_REAL, 0, 0);

	// A thread made while timers run.
	struct sigaction ticking = {.sa_handler = note};
	sigaction(SIGALRM, &ticking, NULL);
	set(ITIMER_REAL, 1000, 1000);
	set(ITIMER_PROF, 1000, 1000);
	pthread_t thread;
	uint64_t theirs = 0, mine = 0;
	pthread_create(&thread, NULL, summing, &theirs);
	summing(&mine);
	pthread_join(thread, NULL);
	set(ITIMER_REAL, 0, 0);
	set(ITIMER_PROF, 0, 0);
	printf("with two timers every thousandth of a second, a thread made then and the one that made it each sum rightly: %d %d\n", theirs == 9000004500000500000ull, mine == theirs);

	// A copy of the process, and a program it becomes.
	int status;
	set(ITIMER_VIRTUAL, 2000000, 300000);
	pid_t child = fork();
	if (!child) {
		getitimer(ITIMER_VIRTUAL, &t);
		_exit(micros(t.it_value) > 0 || micros(t.it_interval) > 0);
	}
	waitpid(child, &status, 0);
	printf("a copy of the process has its timer: %d\n", WEXITSTATUS(status));
	set(ITIMER_VIRTUAL, 0, 0);
	char path[4096];
	uint32_t size = sizeof path;
	_NSGetExecutablePath(path, &size);
	child = fork();
	if (!child) {
		signal(SIGVTALRM, SIG_DFL);
		set(ITIMER_VIRTUAL, 2000000, 300000); // long enough for a program to start in
		execl(path, path, "became", NULL);
		_exit(9);
	}
	waitpid(child, &status, 0);
	printf("and computing, it is %s\n", ending(status));

	// The limit on the time a process may run.
	child = fork();
	if (!child) {
		struct rlimit l = {0, 5}, got;
		came[SIGXCPU] = 0;
		int set_ = setrlimit(RLIMIT_CPU, &l);
		int at_once = came[SIGXCPU];
		computes(SIGXCPU, 2, 0.1);
		getrlimit(RLIMIT_CPU, &got);
		printf("a limit of no time at all: %s; the process is told at once: %d, and once: %d; the limit says %llu and %llu\n", set_ ? strerror(errno) : "set", at_once, came[SIGXCPU] == 1, (unsigned long long)got.rlim_cur,
		       (unsigned long long)got.rlim_max);
		_exit(0);
	}
	waitpid(child, &status, 0);
	child = fork();
	if (!child) {
		struct rlimit l = {1, 2};
		came[SIGXCPU] = 0;
		setrlimit(RLIMIT_CPU, &l);
		int told = computes(SIGXCPU, 1, 10);
		int again = computes(SIGXCPU, 2, 0.3);
		printf("a limit of a second, and two at most: computing, the process is told: %d, and not again: %d\n", told, !again);
		_exit(0);
	}
	waitpid(child, &status, 0);
	child = fork();
	if (!child) {
		struct rlimit l = {1, 1};
		signal(SIGXCPU, SIG_DFL);
		setrlimit(RLIMIT_CPU, &l);
		computes(0, 1, 10);
		_exit(7);
	}
	waitpid(child, &status, 0);
	printf("a limit of a second, of a process that does not catch the signal: it is %s\n", ending(status));
	child = fork();
	if (!child) {
		struct rlimit l = {1, 1};
		signal(SIGXCPU, SIG_IGN);
		setrlimit(RLIMIT_CPU, &l);
		pid_t beside;
		char *args[] = {path, "computes", NULL};
		extern char **environ;
		posix_spawnattr_t attr;
		posix_spawnattr_init(&attr);
		sigset_t defaults;
		sigemptyset(&defaults);
		sigaddset(&defaults, SIGXCPU);
		posix_spawnattr_setsigdefault(&attr, &defaults);
		posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGDEF);
		if (posix_spawn(&beside, path, NULL, &attr, args, environ))
			_exit(8);
		int theirs_;
		waitpid(beside, &theirs_, 0);
		_exit(WIFSIGNALED(theirs_) ? WTERMSIG(theirs_) : 100 + WEXITSTATUS(theirs_));
	}
	waitpid(child, &status, 0);
	printf("a program started beside a process with that limit, computing: its end is told as %d\n", WEXITSTATUS(status));
	return 0;
}
