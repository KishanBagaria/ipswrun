// pselect changes the mask for the wait only. A handler runs under the
// temporary mask, but sees and returns to the original one in ucontext.
#include <errno.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/ucontext.h>
#include <unistd.h>

#define check(e) do { if (!(e)) { fprintf(stderr, "failed %s\n", #e); exit(1); } } while (0)

static int channel[2];
static volatile sig_atomic_t calls, mask, context;
static _Atomic int started;
static pthread_t target;
static sigset_t temporary, original;
enum { immediate, timed, readable, badtime, badfd, badmask };
enum { unblocked, blocked, replaced, nomask, process, masked_timeout };

static void catch(int signum, siginfo_t *info, void *u) {
	int saved = errno;
	sigset_t set;
	sigprocmask(SIG_SETMASK, NULL, &set);
	mask = set;
	context = ((ucontext_t *)u)->uc_sigmask;
	calls++;
	errno = saved;
}

static void report(int r, int ready) {
	sigset_t after, pending;
	check(!sigprocmask(SIG_SETMASK, NULL, &after) && !sigpending(&pending));
	printf(" -> %d ready %d caught %d mask %x context %x after %x pending %d\n",
	    r, ready, (int)calls, (unsigned)mask, (unsigned)context, after, !!sigismember(&pending, SIGUSR1));
}

static void reset(int mask_signal) {
	sigset_t zero = 0;
	check(!sigprocmask(SIG_SETMASK, &zero, NULL));
	original = 0;
	sigaddset(&original, SIGWINCH);
	if (mask_signal) sigaddset(&original, SIGUSR1);
	check(!sigprocmask(SIG_SETMASK, &original, NULL));
	calls = mask = context = 0;
}

static void preexisting(int kind, int mode, const sigset_t *invalid) {
	reset(1);
	if (kind == 1) check(!pthread_kill(pthread_self(), SIGUSR1));
	if (kind == 2) check(!kill(getpid(), SIGUSR1));
	int d = channel[0];
	fd_set s;
	FD_ZERO(&s);
	FD_SET(d, &s);
	struct timespec t = {0, mode == immediate ? 0 : 25000000};
	if (mode == readable) check(write(channel[1], "z", 1) == 1);
	if (mode == badtime) t.tv_nsec = 1000000001;
	if (mode == badfd) {
		d = channel[1] + 2;
		FD_SET(d, &s);
	}
	printf("pending %d mode %d", kind, mode);
	int r = pselect(d + 1, &s, NULL, NULL, &t, mode == badmask ? invalid : &temporary);
	report(r < 0 ? -errno : r, !!FD_ISSET(channel[0], &s));
	if (mode == readable) {
		char b;
		check(read(channel[0], &b, 1) == 1);
	}
}

static void *send_signal(void *arg) {
	int mode = (int)(intptr_t)arg;
	for (int i = 0; i < 500; i++) {
		usleep(1000);
		if (!started) continue;
		thread_basic_info_data_t info;
		mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
		check(!thread_info(pthread_mach_thread_np(target), THREAD_BASIC_INFO, (thread_info_t)&info, &count));
		if (info.run_state != TH_STATE_WAITING) continue;
		if (mode == replaced) {
			check(!close(channel[0]));
		} else {
			if (mode == process) check(!kill(getpid(), SIGUSR1));
			else check(!pthread_kill(target, SIGUSR1));
			if (mode == blocked || mode == nomask) check(write(channel[1], "a", 1) == 1);
		}
		return NULL;
	}
	exit(2);
}

static void during(int mode, int no_fds) {
	check(!pipe(channel));
	reset(mode != blocked && mode != masked_timeout);
	started = 0;
	pthread_t thread;
	check(!pthread_create(&thread, NULL, send_signal, (void *)(intptr_t)mode));
	sigset_t set = temporary;
	if (mode == blocked || mode == masked_timeout) sigaddset(&set, SIGUSR1);
	struct timespec timeout = {0, mode == masked_timeout ? 100000000 : 600000000};
	int d = channel[0];
	fd_set s;
	FD_ZERO(&s);
	FD_SET(d, &s);
	printf("during %d empty %d", mode, no_fds);
	started = 1;
	int r = pselect(no_fds ? 0 : d + 1, no_fds ? NULL : &s, NULL, NULL, &timeout, mode == nomask ? NULL : &set);
	report(r < 0 ? -errno : r, !no_fds && FD_ISSET(d, &s));
	check(!pthread_join(thread, NULL));
	if (mode != replaced) close(d);
	close(channel[1]);
}

int main(void) {
	alarm(15);
	struct sigaction sa = {.sa_sigaction = catch, .sa_flags = SA_SIGINFO | SA_RESTART};
	check(!sigaction(SIGUSR1, &sa, NULL));
	sigaddset(&temporary, SIGUSR2);
	sigaddset(&temporary, SIGSTOP);
	sigaddset(&temporary, SIGKILL);
	void *invalid = mmap(NULL, getpagesize(), PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
	check(invalid != MAP_FAILED);
	check(!pipe(channel));
	for (int k = 0; k < 3; k++) for (int m = immediate; m <= badmask; m++) preexisting(k, m, invalid);
	close(channel[0]);
	close(channel[1]);
	target = pthread_self();
	for (int m = unblocked; m <= masked_timeout; m++) during(m, 0);
	during(unblocked, 1);
	during(masked_timeout, 1);
	return 0;
}
