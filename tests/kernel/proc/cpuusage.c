// The numbers belong to this run. Check what advances them, and compare the
// independent Mach and BSD views of the same work.
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#define check(expr) do { if (!(expr)) { fprintf(stderr, "failed %s\n", #expr); exit(1); } } while (0)

static mach_port_t host;
static natural_t ncpu;
static mach_timebase_info_data_t timebase;

static uint64_t ns(void) {
	return mach_absolute_time() * timebase.numer / timebase.denom;
}

static host_cpu_load_info_data_t processors(void) {
	natural_t n;
	processor_info_array_t info;
	mach_msg_type_number_t count;
	check(host_processor_info(host, PROCESSOR_CPU_LOAD_INFO, &n, &info, &count) == KERN_SUCCESS);
	check(n && (!ncpu || n == ncpu) && count == n * PROCESSOR_CPU_LOAD_INFO_COUNT);
	ncpu = n;
	host_cpu_load_info_data_t sum = {0};
	for (unsigned i = 0; i < count; i++)
		sum.cpu_ticks[i % CPU_STATE_MAX] += info[i];
	check(sum.cpu_ticks[CPU_STATE_NICE] == 0);
	check(vm_deallocate(mach_task_self(), (vm_address_t)info, count * sizeof(*info)) == KERN_SUCCESS);
	return sum;
}

static void load(void) {
	host = mach_host_self();
	check(mach_timebase_info(&timebase) == KERN_SUCCESS);
	uint64_t start = ns();
	host_cpu_load_info_data_t before = processors();
	volatile unsigned sum = 0;
	do {
		for (unsigned i = 0; i < 100000; ++i) sum += i;
	} while (ns() - start < 120000000);
	host_cpu_load_info_data_t work = processors();
	check(work.cpu_ticks[CPU_STATE_USER] > before.cpu_ticks[CPU_STATE_USER]);
	check(usleep(120000) == 0);
	host_cpu_load_info_data_t slept = processors();
	uint64_t elapsed = ns() - start;
	check(slept.cpu_ticks[CPU_STATE_IDLE] > work.cpu_ticks[CPU_STATE_IDLE]);
	uint64_t total = 0;
	for (int i = 0; i < CPU_STATE_MAX; ++i)
		total += (natural_t)(slept.cpu_ticks[i] - before.cpu_ticks[i]);
	// Each of user, system and idle is rounded down separately per processor.
	uint64_t expected = elapsed * ncpu / 10000000;
	check(total <= expected + 4*ncpu && total + 4*ncpu >= expected);
	printf("per CPU: work, idle, 100 ticks per second, no nice ticks\n");

	for (int wide = 0; wide <= 1; ++wide) {
		host_cpu_load_info_data_t info = {0};
		for (int n = 3; n <= 5; ++n) {
			mach_msg_type_number_t count = n;
			int r = wide ? host_statistics64(host, HOST_CPU_LOAD_INFO, (host_info64_t)&info, &count)
			             : host_statistics(host, HOST_CPU_LOAD_INFO, (host_info_t)&info, &count);
			check(n == 3 ? r == KERN_FAILURE : r == KERN_SUCCESS && count == 4);
		}
		// The host total may be cached. A later live read covers at least as much.
		host_cpu_load_info_data_t live = processors();
		for (int i = 0; i < CPU_STATE_MAX; ++i)
			check(info.cpu_ticks[i] <= live.cpu_ticks[i]);
		check(info.cpu_ticks[CPU_STATE_USER] && info.cpu_ticks[CPU_STATE_IDLE]);
	}
	printf("host_statistics and host_statistics64: four words, bounded by live totals\n");
}

static struct rusage usage(int who) {
	struct rusage u;
	check(!getrusage(who, &u));
	return u;
}

static int switches(void) {
	task_events_info_data_t events;
	mach_msg_type_number_t count = TASK_EVENTS_INFO_COUNT;
	check(task_info(mach_task_self(), TASK_EVENTS_INFO, (task_info_t)&events, &count) == KERN_SUCCESS);
	return events.csw;
}

static volatile sig_atomic_t seen;
static void handle(int sig) {
	struct rusage u;
	if (!getrusage(RUSAGE_SELF, &u)) seen = u.ru_nsignals;
}

int main(void) {
	load();
	struct rusage a = usage(RUSAGE_SELF);
	int first = switches();
	check(!usleep(20000));
	struct rusage b = usage(RUSAGE_SELF);
	check(b.ru_nivcsw > a.ru_nivcsw && b.ru_nvcsw == a.ru_nvcsw);
	struct timeval tv = {0, 20000};
	check(!select(0, NULL, NULL, NULL, &tv));
	struct rusage c = usage(RUSAGE_SELF);
	check(c.ru_nvcsw == b.ru_nvcsw + 1);
	check(!poll(NULL, 0, 20));
	struct rusage d = usage(RUSAGE_SELF);
	check(d.ru_nivcsw > c.ru_nivcsw && d.ru_nvcsw == c.ru_nvcsw);
	int last = switches();
	check(last >= first + 3 && first <= b.ru_nvcsw + b.ru_nivcsw && last >= d.ru_nvcsw + d.ru_nivcsw);
	printf("switches: select voluntary, usleep and poll involuntary, all in TASK_EVENTS_INFO\n");

	check(signal(SIGUSR1, handle) != SIG_ERR);
	check(kill(getpid(), SIGUSR1) == 0 && seen == d.ru_nsignals + 1);
	sigset_t mask;
	sigemptyset(&mask);
	sigaddset(&mask, SIGUSR1);
	check(!sigprocmask(SIG_BLOCK, &mask, NULL));
	check(!kill(getpid(), SIGUSR1));
	int sig;
	check(!sigwait(&mask, &sig) && sig == SIGUSR1);
	check(!sigprocmask(SIG_UNBLOCK, &mask, NULL));
	check(signal(SIGUSR1, SIG_IGN) != SIG_ERR);
	check(!kill(getpid(), SIGUSR1));
	check(usage(RUSAGE_SELF).ru_nsignals == seen);
	printf("signals: counted at handler entry, skipped by sigwait and ignore\n");

	struct rusage children = usage(RUSAGE_CHILDREN);
	pid_t child = fork();
	check(child >= 0);
	if (child == 0) {
		signal(SIGUSR1, handle);
		kill(getpid(), SIGUSR1);
		usleep(20000);
		_exit(0);
	}
	struct rusage one;
	int status;
	check(wait4(child, &status, 0, &one) == child && status == 0);
	struct rusage all = usage(RUSAGE_CHILDREN);
	check(one.ru_nsignals == 1 && one.ru_nivcsw && all.ru_nsignals == children.ru_nsignals + 1);
	check(all.ru_nvcsw == children.ru_nvcsw + one.ru_nvcsw && all.ru_nivcsw == children.ru_nivcsw + one.ru_nivcsw);
	printf("wait4 and RUSAGE_CHILDREN: child's signal and switches\n");
}
