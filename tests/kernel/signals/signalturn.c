// A sender that keeps computing must let the target take its signal, and
// let a kqueue start a worker for a Mach message. Check the thread chosen
// for process CPU timers when another thread is already in sigwait.
#include <dispatch/dispatch.h>
#include <errno.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>
#include <unistd.h>

#define check(e) do { if (!(e)) { fprintf(stderr, "failed %s\n", #e); exit(1); } } while (0)

static _Atomic int caught, on_worker;
static pthread_t main_thread;
static int fds[2];
static mach_timebase_info_data_t scale;

static void note(int sig) {
	on_worker = !pthread_equal(pthread_self(), main_thread);
	caught = sig;
}

static uint64_t until(unsigned milliseconds) {
	return mach_absolute_time() + (uint64_t)milliseconds * 1000000 * scale.denom / scale.numer;
}

static void *reader(void *unused) {
	char byte;
	check(read(fds[0], &byte, 1) == -1 && errno == EINTR);
	return NULL;
}

static void send_signal(void) {
	check(!pipe(fds));
	pthread_t t;
	check(!pthread_create(&t, NULL, reader, NULL));
	thread_basic_info_data_t b;
	for (int i = 0; ; i++) {
		check(i < 200);
		usleep(2000);
		mach_msg_type_number_t n = THREAD_BASIC_INFO_COUNT;
		check(!thread_info(pthread_mach_thread_np(t), THREAD_BASIC_INFO, (thread_info_t)&b, &n));
		if (b.run_state == TH_STATE_WAITING) break;
	}
	uint64_t end = until(500);
	check(!pthread_kill(t, SIGUSR1));
	while (!caught && mach_absolute_time() < end) getppid();
	check(caught == SIGUSR1 && on_worker);
	check(!pthread_join(t, NULL));
	close(fds[0]);
	close(fds[1]);
	printf("pthread_kill: handler ran while the sender kept calling the kernel\n");
}

static void send_message(void) {
	mach_port_t port;
	check(!mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port));
	dispatch_queue_t queue = dispatch_queue_create("test.mach", DISPATCH_QUEUE_SERIAL);
	dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_RECV, port, 0, queue);
	__block _Atomic int done = 0;
	dispatch_semaphore_t ready = dispatch_semaphore_create(0);
	dispatch_source_set_registration_handler(source, ^{ dispatch_semaphore_signal(ready); });
	dispatch_source_set_event_handler(source, ^{
		struct { mach_msg_header_t h; mach_msg_max_trailer_t trailer; } msg;
		check(!mach_msg(&msg.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof msg, port, 0, 0));
		done = msg.h.msgh_id;
	});
	dispatch_activate(source);
	check(!dispatch_semaphore_wait(ready, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC)));
	usleep(200000); // let the registration worker park
	mach_msg_header_t h = {MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0), sizeof h, port, 0, 0, 1234};
	uint64_t end = until(500);
	check(!mach_msg(&h, MACH_SEND_MSG, sizeof h, 0, 0, 0, 0));
	while (!done && mach_absolute_time() < end) {}
	check(done == 1234);
	dispatch_source_cancel(source);
	printf("watched port: a dispatch worker received the message while the sender spun\n");
}

static int which, blocked;

static long us(struct timeval tv) {
	return tv.tv_sec * 1000000L + tv.tv_usec;
}

// Entry into poll can use up the last microsecond of a profiling
// interval. The debit belongs to the return to user mode. In particular,
// that same poll still waits the requested time on macOS 27.3.1.
static void timer_wait(void) {
	int fds[2];
	check(!pipe(fds));
	struct pollfd set[200];
	for (int i = 0; i < 200; i++)
		set[i] = (struct pollfd){fds[0], POLLIN, 0};
	struct itimerval value = {.it_value = {0, 1}};
	uint64_t earliest = until(5);
	check(!setitimer(ITIMER_PROF, &value, NULL));
	check(!poll(set, 200, 20));
	check(mach_absolute_time() >= earliest);
	check(!setitimer(ITIMER_PROF, &(struct itimerval){0}, NULL));
	close(fds[0]);
	close(fds[1]);
	printf("profiling time spent entering poll did not interrupt the wait\n");
}

static void timer_clocks(void) {
	struct itimerval start = {.it_value = {5, 0}}, v, p;
	check(!setitimer(ITIMER_VIRTUAL, &start, NULL));
	check(!setitimer(ITIMER_PROF, &start, NULL));
	uint64_t end = until(200);
	while (mach_absolute_time() < end)
		for (int i = 0; i < 100; i++) getppid();
	check(!getitimer(ITIMER_VIRTUAL, &v));
	check(!getitimer(ITIMER_PROF, &p));
	check(!setitimer(ITIMER_VIRTUAL, &(struct itimerval){0}, NULL));
	check(!setitimer(ITIMER_PROF, &(struct itimerval){0}, NULL));
	check(us(v.it_value) > us(p.it_value) + 1000);
	printf("a syscall loop used more profiling time than virtual time\n");
}

static void *burn(void *unused) {
	sigset_t mask;
	sigemptyset(&mask);
	sigaddset(&mask, SIGPROF);
	sigaddset(&mask, SIGVTALRM);
	if (!blocked) check(!pthread_sigmask(SIG_UNBLOCK, &mask, NULL));
	usleep(30000);
	struct itimerval value = {.it_value = {0, 50000}};
	check(!setitimer(which, &value, NULL));
	uint64_t end = until(350);
	volatile unsigned sum = 0;
	while (!caught && mach_absolute_time() < end)
		for (int j = 0; j < 100000; j++) sum += j;
	check(!setitimer(which, &(struct itimerval){0}, NULL));
	check(!pthread_kill(main_thread, SIGUSR2));
	return NULL;
}

static void timers(void) {
	sigset_t mask, prev;
	sigemptyset(&mask);
	sigaddset(&mask, SIGPROF);
	sigaddset(&mask, SIGVTALRM);
	sigaddset(&mask, SIGUSR2);
	check(!pthread_sigmask(SIG_BLOCK, &mask, &prev));
	for (which = ITIMER_VIRTUAL; which <= ITIMER_PROF; which++) {
		int expected = which == ITIMER_VIRTUAL ? SIGVTALRM : SIGPROF;
		for (blocked = 0; blocked <= 1; blocked++) {
			caught = on_worker = 0;
			pthread_t t;
			check(!pthread_create(&t, NULL, burn, NULL));
			int sig;
			check(!sigwait(&mask, &sig));
			check(!pthread_join(t, NULL));
			if (blocked) {
				check(sig == expected && !caught);
				check(!sigwait(&mask, &sig) && sig == SIGUSR2);
			} else {
				check(sig == SIGUSR2 && caught == expected && on_worker);
			}
		}
	}
	check(!pthread_sigmask(SIG_SETMASK, &prev, NULL));
	printf("virtual and profiling timers: computing thread first, sigwait if blocked\n");
}

int main(void) {
	check(!mach_timebase_info(&scale));
	main_thread = pthread_self();
	struct sigaction sa = {.sa_handler = note};
	check(!sigaction(SIGUSR1, &sa, NULL) && !sigaction(SIGUSR2, &sa, NULL));
	check(!sigaction(SIGPROF, &sa, NULL) && !sigaction(SIGVTALRM, &sa, NULL));
	send_signal();
	send_message();
	timer_wait();
	timer_clocks();
	timers();
}
