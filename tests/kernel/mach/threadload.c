// Recent processor share in both thread_info records, and the CPU time of
// a thread that has since ended, as reported by the task.
#include <TargetConditionals.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#if TARGET_OS_OSX
#include <libproc.h>
#endif

#define check(expr) do { if (!(expr)) { fprintf(stderr, "failed %s\n", #expr); exit(1); } } while (0)

static task_absolutetime_info_data_t times(void) {
	task_absolutetime_info_data_t t = {0};
	mach_msg_type_number_t n = TASK_ABSOLUTETIME_INFO_COUNT;
	check(!task_info(mach_task_self(), TASK_ABSOLUTETIME_INFO, (task_info_t)&t, &n));
	check(t.total_user >= t.threads_user && t.total_system >= t.threads_system);
	return t;
}

static void *work(void *unused) {
	mach_timebase_info_data_t scale;
	check(!mach_timebase_info(&scale));
	uint64_t duration = 500000000ULL * scale.denom / scale.numer;
	uint64_t start = mach_absolute_time();
	volatile unsigned sum = 0;
	do {
		for (unsigned i = 0; i < 100000; ++i) sum += i;
	} while (mach_absolute_time() - start < duration);
	return NULL;
}

static int share(thread_t t, int extended) {
	if (extended) {
		thread_extended_info_data_t e;
		mach_msg_type_number_t n = THREAD_EXTENDED_INFO_COUNT;
		check(!thread_info(t, THREAD_EXTENDED_INFO, (thread_info_t)&e, &n));
		return e.pth_cpu_usage;
	}
	thread_basic_info_data_t b;
	mach_msg_type_number_t n = THREAD_BASIC_INFO_COUNT;
	check(!thread_info(t, THREAD_BASIC_INFO, (thread_info_t)&b, &n));
	return b.cpu_usage;
}

int main(void) {
	thread_t self = mach_thread_self();
	task_absolutetime_info_data_t before = times();
	work(NULL);
	int basic = share(self, 0), extended = share(self, 1);
	check(basic > 0 && basic <= TH_USAGE_SCALE && extended > 0 && extended <= TH_USAGE_SCALE);
	check(!usleep(560000));
	check(share(self, 0) < basic && share(self, 1) < extended);
	printf("basic and extended processor share: positive after work, lower after sleep\n");

	task_absolutetime_info_data_t one = times();
	check(one.total_user > before.total_user && one.threads_user > before.threads_user);
	pthread_t second;
	check(!pthread_create(&second, NULL, work, NULL));
	check(!pthread_join(second, NULL));
	check(!usleep(100000));
	task_absolutetime_info_data_t both = times();
	check(both.total_user > one.total_user && both.total_user > both.threads_user);
	task_power_info_data_t power = {0};
	mach_msg_type_number_t n = TASK_POWER_INFO_COUNT;
	check(!task_info(mach_task_self(), TASK_POWER_INFO, (task_info_t)&power, &n));
	check(power.total_user >= both.total_user && power.total_system >= both.total_system);
	printf("absolute and power time: both threads in totals, only the survivor in live time\n");
#if TARGET_OS_OSX
	struct proc_taskinfo proc;
	check(proc_pidinfo(getpid(), PROC_PIDTASKINFO, 0, &proc, sizeof(proc)) == sizeof(proc));
	check(proc.pti_total_user >= both.total_user && proc.pti_total_user > proc.pti_threads_user);
	printf("proc_pidinfo: ended thread excluded from live time\n");
#endif
}
