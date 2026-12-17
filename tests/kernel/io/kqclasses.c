// A timer of libdispatch's that goes on firing while a source of another class of service is
// told of a signal again and again, each time with the timer coming due before the signal's
// event is handed to a thread, so that the two are ready to be handed out together: the kernel's
// kqueue of the work queue keeps the events of each class apart, and starts a thread for each
// class with its own events alone (xnu's kqworkq, a queue and a request for each class).
// libdispatch handles a timer's event only on the thread that manages its events, so a timer
// whose event went to another class's thread, with that class's events, would never fire again.
// The timer fires every millisecond; the signals' source is on a queue of a class that may have
// more threads than processors (overcommit). It prints the same natively on a Mac as under
// ipswrun.
#include <dispatch/dispatch.h>
#include <mach/mach_time.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <unistd.h>

static _Atomic long ticks, told;
static mach_timebase_info_data_t base;

// spin runs, without a call to the kernel, for about this many microseconds: after a signal, the
// timer comes due while the program is busy, before either event is handed out.
static void spin(uint64_t microseconds) {
	uint64_t end = mach_absolute_time() + microseconds * 1000 * base.denom / base.numer;
	while (mach_absolute_time() < end)
		;
}

// went_past waits up to two seconds for a count to go past a value.
static int went_past(_Atomic long *count, long value) {
	for (int i = 0; i < 2000; i++) {
		if (atomic_load(count) > value)
			return 1;
		usleep(1000);
	}
	return 0;
}

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	mach_timebase_info(&base);
	signal(SIGUSR1, SIG_IGN); // told to the source, and to nothing else
	dispatch_queue_t timers = dispatch_queue_create("com.example.ipswrun.timer", DISPATCH_QUEUE_SERIAL);
	dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, timers);
	dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_MSEC), NSEC_PER_MSEC, 0);
	dispatch_source_set_event_handler(timer, ^{
		atomic_fetch_add(&ticks, 1);
	});
	dispatch_resume(timer);
	const unsigned long overcommit = 2; // DISPATCH_QUEUE_OVERCOMMIT
	dispatch_source_t signals = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGUSR1, 0, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, overcommit));
	dispatch_source_set_event_handler(signals, ^{
		atomic_fetch_add(&told, (long)dispatch_source_get_data(signals));
	});
	dispatch_resume(signals);
	printf("the timer fired first: %s\n", went_past(&ticks, 0) ? "yes" : "no");

	const int rounds = 50;
	int round;
	for (round = 0; round < rounds; round++) {
		long before = atomic_load(&ticks);
		kill(getpid(), SIGUSR1);
		spin(1500);
		if (!went_past(&told, round)) {
			printf("signal %d was never told\n", round + 1);
			break;
		}
		if (!went_past(&ticks, before)) {
			printf("the timer stopped after signal %d\n", round + 1);
			break;
		}
	}
	if (round == rounds)
		printf("the timer went on firing after each of %d signals, and each was told\n", rounds);
	return 0;
}
