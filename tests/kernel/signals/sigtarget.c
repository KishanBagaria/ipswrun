// A process signal is attached to one thread. sigpending is local,
// whereas sigwait can consume a matching signal from another thread.
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define check(e) do { if (!(e)) { fprintf(stderr, "failed %s\n", #e); exit(1); } } while (0)

static _Atomic int who, caught, started;
static _Thread_local int me;
static pthread_t main_thread;
static sigset_t one, both;
static int source, step, blocked, seen, left, received, wait_error, *out;
enum { process, to_main, to_self, raised };
enum { leave, unblock, collect };
enum { ordinary, two_threads, unrelated, no_output, bad_output, earlier };
static int action;

static void handler(int sig) {
	who = me;
	caught++;
}

static int pending(void) {
	sigset_t p;
	check(!sigpending(&p));
	return !!sigismember(&p, SIGUSR1) + 2 * !!sigismember(&p, SIGUSR2);
}

static void set_mask(int block) {
	check(!pthread_sigmask(block ? SIG_BLOCK : SIG_UNBLOCK, &one, NULL));
}

static void *sender(void *arg) {
	me = 2;
	set_mask(blocked & 2);
	switch (source) {
	case process: check(!kill(getpid(), SIGUSR1)); break;
	case to_main: check(!pthread_kill(main_thread, SIGUSR1)); break;
	case to_self: check(!pthread_kill(pthread_self(), SIGUSR1)); break;
	case raised: check(!raise(SIGUSR1)); break;
	}
	seen = pending();
	if (step == unblock) set_mask(0);
	if (step == collect) {
		int sig;
		check(!sigwait(&one, &sig) && sig == SIGUSR1);
	}
	left = pending();
	return NULL;
}

static void send_from_worker(int mask, int kind, int after) {
	blocked = mask;
	source = kind;
	step = after;
	who = caught = 0;
	set_mask(blocked & 1);
	pthread_t t;
	check(!pthread_create(&t, NULL, sender, NULL));
	check(!pthread_join(t, NULL));
	int waiting = pending(), early = caught;
	set_mask(0);
	printf("block %d send %d step %d worker %d/%d main %d before %d who %d calls %d\n",
	    blocked, source, step, seen, left, waiting, early, who, caught);
}

static void *waiter(void *arg) {
	me = 2;
	if (action == two_threads) check(!pthread_kill(pthread_self(), SIGUSR1));
	if (action == unrelated) check(!pthread_sigmask(SIG_UNBLOCK, &both, NULL));
	started = 1;
	wait_error = sigwait(action == two_threads ? &both : &one, out);
	left = pending();
	return NULL;
}

static void sleeping(pthread_t t) {
	for (int i = 0; i < 500; i++) {
		usleep(1000);
		if (!started) continue;
		thread_basic_info_data_t info;
		mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
		check(!thread_info(pthread_mach_thread_np(t), THREAD_BASIC_INFO, (thread_info_t)&info, &count));
		if (info.run_state == TH_STATE_WAITING) return;
	}
	exit(2);
}

static void waiting(int how, int *invalid) {
	action = how;
	who = caught = started = received = 0;
	out = how == no_output ? NULL : how == bad_output ? invalid : &received;
	if (how == two_threads) check(!pthread_kill(main_thread, SIGUSR2));
	if (how == earlier) set_mask(0);
	pthread_t t;
	check(!pthread_create(&t, NULL, waiter, NULL));
	int early = 0;
	if (how != two_threads) {
		sleeping(t);
		if (how == unrelated) check(!pthread_kill(t, SIGUSR2));
		early = caught;
		check(!kill(getpid(), SIGUSR1));
		if (how == earlier) check(!pthread_kill(t, SIGUSR1));
	}
	check(!pthread_join(t, NULL));
	printf("wait %d result %d got %d worker %d main %d early %d calls %d who %d\n",
	    how, wait_error, received, left, pending(), early, caught, who);
	set_mask(1);
}

static _Atomic int waiting_count, finished;
static void compete(int number) {
	me = number;
	set_mask(0);
	waiting_count++;
	while (!finished) usleep(1000);
	set_mask(1);
}
static void work(void *done) {
	compete(3);
	dispatch_semaphore_signal(done);
}
static void *ordinary_thread(void *arg) {
	compete(2);
	return NULL;
}

static void workqueue(void) {
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	set_mask(1);
	for (int both_ready = 0; both_ready <= 1; both_ready++) {
		who = caught = waiting_count = finished = 0;
		dispatch_async_f(dispatch_get_global_queue(0, 0), done, work);
		while (!waiting_count) usleep(1000);
		pthread_t t;
		if (both_ready) {
			check(!pthread_create(&t, NULL, ordinary_thread, NULL));
			while (waiting_count < 2) usleep(1000);
		}
		check(!kill(getpid(), SIGUSR1));
		while (!caught) usleep(1000);
		finished = 1;
		if (both_ready) check(!pthread_join(t, NULL));
		check(!dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER));
		printf("workqueue competing %d calls %d who %d\n", both_ready, caught, who);
	}
}

static void dispositions(void) {
	int sigs[] = {SIGUSR1, SIGCHLD, SIGIO, SIGWINCH, SIGURG, SIGINFO, SIGCONT};
	for (int i = 0; i < sizeof sigs / sizeof sigs[0]; i++) {
		int sig = sigs[i];
		sigset_t mask = 0;
		sigaddset(&mask, sig);
		sigaddset(&mask, SIGUSR2);
		check(!pthread_sigmask(SIG_BLOCK, &mask, NULL));
		for (int ignore = 0; ignore <= 1; ignore++) {
			check(signal(sig, ignore ? SIG_IGN : SIG_DFL) != SIG_ERR);
			check(!kill(getpid(), sig));
			sigset_t p;
			check(!sigpending(&p));
			int queued = !!sigismember(&p, sig), n;
			if (queued) check(!sigwait(&mask, &n) && n == sig);
			// Send a second signal so an ignored one cannot hang this wait.
			one = mask;
			action = ordinary;
			started = received = 0;
			out = &received;
			pthread_t t;
			check(!pthread_create(&t, NULL, waiter, NULL));
			sleeping(t);
			check(!kill(getpid(), sig));
			if (!queued) check(!kill(getpid(), SIGUSR2));
			check(!pthread_join(t, NULL) && !wait_error);
			printf("signal %d ignored %d pending %d got %d\n", sig, ignore, queued, received);
		}
		check(signal(sig, SIG_DFL) != SIG_ERR);
		check(!pthread_sigmask(SIG_UNBLOCK, &mask, NULL));
	}
	one = 0;
}

enum { self, exited, alive, discarded, reset, caught_cont };
static void *post(void *arg) {
	int sigs[] = {SIGUSR1, SIGUSR2, SIGTERM, SIGHUP, SIGINT, SIGALRM, SIGQUIT,
	    SIGXCPU, SIGTSTP, SIGPIPE, SIGTTIN, SIGTTOU, SIGCONT, SIGWINCH};
	for (int i = 0; i < sizeof sigs / sizeof sigs[0]; i++)
		check(!pthread_kill(pthread_self(), sigs[i]));
	sigset_t p;
	check(!sigpending(&p));
	printf("posted %x ", p);
	started = 1;
	if (action == alive) pause();
	return NULL;
}

static void across_exec(int how) {
	pid_t pid = fork();
	check(pid >= 0);
	if (pid == 0) {
		char path[1024];
		uint32_t size = sizeof path;
		check(!_NSGetExecutablePath(path, &size));
		sigset_t p;
		sigfillset(&p);
		check(!pthread_sigmask(SIG_SETMASK, &p, NULL));
		check(signal(SIGWINCH, handler) != SIG_ERR);
		if (how == caught_cont) check(signal(SIGCONT, handler) != SIG_ERR);
		printf("exec %d ", how);
		started = 0;
		action = how;
		if (how == self) post(NULL);
		else {
			pthread_t t;
			check(!pthread_create(&t, NULL, post, NULL));
			if (how == alive) sleeping(t);
			else check(!pthread_join(t, NULL));
		}
		if (how == discarded || how == reset) check(signal(SIGUSR1, SIG_IGN) != SIG_ERR);
		if (how == reset) check(signal(SIGUSR1, SIG_DFL) != SIG_ERR);
		check(!sigpending(&p));
		printf("before %x ", p);
		execl(path, path, "after", (char *)NULL);
		_exit(3);
	}
	int status;
	check(waitpid(pid, &status, 0) == pid && status == 0);
}

int main(int argc, char **argv) {
	setbuf(stdout, NULL);
	if (argc > 1) {
		sigset_t p;
		check(!sigpending(&p));
		printf("after %x\n", p);
		return 0;
	}
	alarm(30);
	for (int i = self; i <= caught_cont; i++) across_exec(i);
	int n;
	void *empty = NULL;
	printf("null set %d\n", sigwait(empty, &n));
	dispositions();
	me = 1;
	main_thread = pthread_self();
	sigaddset(&one, SIGUSR1);
	both = one;
	sigaddset(&both, SIGUSR2);
	struct sigaction sa = {.sa_handler = handler};
	check(!sigaction(SIGUSR1, &sa, NULL) && !sigaction(SIGUSR2, &sa, NULL));
	for (int i = 0; i < 4; i++)
		for (int k = process; k <= raised; k++) send_from_worker(i, k, leave);
	for (int m = unblock; m <= collect; m++)
		for (int k = process; k <= raised; k++) send_from_worker(3, k, m);
	check(!pthread_sigmask(SIG_BLOCK, &both, NULL));
	for (int i = 0; i < 4; i++) {
		if (i & 1) check(!pthread_kill(main_thread, SIGUSR2));
		else check(!kill(getpid(), SIGUSR1));
		if (i & 2) check(!kill(getpid(), SIGUSR1));
		else check(!pthread_kill(main_thread, SIGUSR1));
		int sig;
		check(!sigwait(&both, &sig));
		printf("two %d first %d pending %d\n", i, sig, pending());
		while (pending()) check(!sigwait(&both, &sig));
	}
	int *invalid = mmap(NULL, getpagesize(), PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
	check(invalid != MAP_FAILED);
	for (int i = 0; i < 2; i++) {
		check(!kill(getpid(), SIGUSR1));
		int r = sigwait(&one, i ? invalid : NULL);
		printf("immediate %d result %d pending %d\n", i, r, pending());
	}
	for (int i = ordinary; i <= earlier; i++) waiting(i, invalid);
	workqueue();
	return 0;
}
