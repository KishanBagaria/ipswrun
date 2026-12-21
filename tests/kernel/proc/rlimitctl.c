// The wakeup control is retired, and none of the CPU or footprint requests but the CPU monitor's
// fatal flag supplies a valid setting. That flag is taken for this process and for a copy of it.
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

extern int proc_rlimit_control(pid_t, int, void *);

static int control(int pid, int kind, uintptr_t arg) {
	return proc_rlimit_control(pid, kind, (void *)arg) ? errno : 0;
}

struct entry {
	int64_t balance, credit, debit, limit, period, last;
};

static int wake(int index, struct entry *out) {
	struct entry data[96];
	int n = index + 1;
	if (syscall(373, 1, getpid(), data, &n) || n != index + 1) return 1;
	*out = data[index];
	return 0;
}

int main(void) {
	int pid = getpid();
	struct { char name[32], group[32], units[32]; } records[96];
	int n = 96;
	if (syscall(373, 2, records, &n, NULL)) return 1;
	int index = 0;
	while (index < n && strcmp(records[index].name, "interrupt_wakeups")) index++;
	struct entry before, after;
	if (index == n || wake(index, &before)) return 2;

	struct proc_rlimit_control_wakeupmon params = {WAKEMON_GET_PARAMS, -123};
	int get = control(-1, RLIMIT_WAKEUPS_MONITOR, (uintptr_t)&params);
	printf("wake get %d unchanged %d null %d bad pointer %d\n", get,
	    params.wm_flags == WAKEMON_GET_PARAMS && params.wm_rate == -123,
	    control(pid, RLIMIT_WAKEUPS_MONITOR, 0), control(-1, RLIMIT_WAKEUPS_MONITOR, 1));
	params.wm_flags = WAKEMON_DISABLE;
	int disable = control(pid, RLIMIT_WAKEUPS_MONITOR, (uintptr_t)&params);
	if (wake(index, &after)) return 3;
	printf("wake disable %d same limit %d same period %d\n", disable,
	    before.limit == after.limit, before.period == after.period);

	printf("cpu missing %d low bits %d high bits %d shifted %d\n",
	    control(-1, RLIMIT_CPU_USAGE_MONITOR, 0), control(pid, RLIMIT_CPU_USAGE_MONITOR, 0xfff),
	    control(pid, RLIMIT_CPU_USAGE_MONITOR, 0xffffe000), control(-1, RLIMIT_CPU_USAGE_MONITOR, 0x1000ULL << 32));
	pid_t child = fork();
	if (child < 0) return 4;
	if (child == 0)
		for (;;) pause();
	printf("cpu fatal %d by pid %d with more %d high bits %d of a copy %d\n",
	    control(-1, RLIMIT_CPU_USAGE_MONITOR, CPUMON_MAKE_FATAL), control(pid, RLIMIT_CPU_USAGE_MONITOR, CPUMON_MAKE_FATAL),
	    control(-1, RLIMIT_CPU_USAGE_MONITOR, 0xffffffff), control(-1, RLIMIT_CPU_USAGE_MONITOR, 0xffffffffULL << 32 | CPUMON_MAKE_FATAL),
	    control(child, RLIMIT_CPU_USAGE_MONITOR, CPUMON_MAKE_FATAL));
	kill(child, SIGKILL);
	waitpid(child, NULL, 0);
	printf("thread explicit pid %d zero refill %d zero percent %d high percent %d\n",
	    control(pid, RLIMIT_THREAD_CPULIMITS, (50 << 8) | 90), control(-1, RLIMIT_THREAD_CPULIMITS, 90),
	    control(-1, RLIMIT_THREAD_CPULIMITS, 50 << 8), control(-1, RLIMIT_THREAD_CPULIMITS, (50 << 8) | 100));
	printf("footprint missing %d other %d unknown %d\n",
	    control(-1, RLIMIT_FOOTPRINT_INTERVAL, 0), control(pid, RLIMIT_FOOTPRINT_INTERVAL, 2), control(pid, 5, 0));
	return 0;
}
