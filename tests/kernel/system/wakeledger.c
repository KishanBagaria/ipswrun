// Compare wakeup credits in this task's ledger, resource usage and power
// info. Timer bins are reported as deltas from an already running task.
#include <mach/mach.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

extern int proc_pid_rusage(int, int, rusage_info_t *);

struct entry {
	int64_t balance, credit, debit, limit, period, last;
};
struct entry_v2 {
	struct entry base;
	int64_t peak, reserved[4];
};
struct sample {
	task_power_info_data_t power;
	struct entry irq;
	int64_t sfi;
};

static int idle, irq, count;

static int locate(void) {
	struct { char name[32], group[32], units[32]; } records[96];
	int n = 96;
	if (syscall(373, 2, records, &n, NULL)) return 1;
	for (int i = 0; i < n; i++) {
		if (!strcmp(records[i].name, "platform_idle_wakeups")) idle = i;
		if (!strcmp(records[i].name, "interrupt_wakeups")) irq = i;
		if (!strncmp(records[i].name, "SFI_CLASS_", 10)) {
			if (i != (count ? count : irq + 1)) return 1;
			count = i + 1;
		}
	}
	return !idle || irq != idle + 1 || !count;
}

static int sample(struct sample *s) {
	struct entry v1[96];
	struct entry_v2 v2[96];
	int n = count;
	if (syscall(373, 1, getpid(), v1, &n) || n != count) return 1;
	if (syscall(373, 4, getpid(), v2, &n) || n != count) return 1;
	for (int i = idle; i < count; i++) {
		struct entry a = v1[i], b = v2[i].base;
		if (a.balance != b.balance || a.credit != b.credit || a.debit != b.debit ||
		    a.balance != a.credit - a.debit || a.limit != b.limit || a.period != b.period ||
		    b.last < a.last || v2[i].peak != -1) return 1;
		if (i != irq && (a.limit != INT64_MAX || a.period || a.debit || a.last != v1[idle].last)) return 1;
		if (i > irq) s->sfi += a.credit;
	}
	s->irq = v1[irq];
	struct rusage_info_v4 ru;
	if (proc_pid_rusage(getpid(), 4, (rusage_info_t *)&ru)) return 1;
	mach_msg_type_number_t words = TASK_POWER_INFO_COUNT;
	if (task_info(mach_task_self(), TASK_POWER_INFO, (task_info_t)&s->power, &words)) return 1;
	return s->power.task_interrupt_wakeups != s->irq.credit ||
	    s->power.task_platform_idle_wakeups != v1[idle].credit ||
	    ru.ri_interrupt_wkups != s->power.task_interrupt_wakeups ||
	    ru.ri_pkg_idle_wkups != s->power.task_platform_idle_wakeups;
}

int main(void) {
	int fd[2];
	if (locate() || pipe(fd) || write(fd[1], "x", 1) != 1) return 1;
	struct pollfd ready = {fd[0], POLLIN, 0};
	struct sample s[5] = {0};
	if (sample(&s[0])) return 2;
	for (int i = 0; i < 3; i++) if (poll(&ready, 1, 0) != 1) return 3;
	if (sample(&s[1])) return 4;
	int delays[] = {1000, 3000, 8000};
	for (int i = 0; i < 3; i++) {
		if (usleep(delays[i]) || sample(&s[i + 2])) return 5;
	}
	close(fd[0]);
	close(fd[1]);
	printf("SFI classes %d interrupt limit %lld period %lld elapsed advanced %d\n",
	    count - irq - 1, s[0].irq.limit, s[0].irq.period, s[4].irq.last > s[0].irq.last);
	const char *step[] = {"ready", "1 ms", "3 ms", "8 ms"};
	for (int i = 0; i < 4; i++) {
		task_power_info_data_t a = s[i].power, b = s[i + 1].power;
		// Whether the package was idle at the deadline depends on other tasks.
		printf("%s interrupts %llu debit %lld idle subset %d bins %llu/%llu SFI %lld\n",
		    step[i], b.task_interrupt_wakeups - a.task_interrupt_wakeups, s[i + 1].irq.debit - s[i].irq.debit,
		    b.task_platform_idle_wakeups - a.task_platform_idle_wakeups <= b.task_interrupt_wakeups - a.task_interrupt_wakeups,
		    b.task_timer_wakeups_bin_1 - a.task_timer_wakeups_bin_1,
		    b.task_timer_wakeups_bin_2 - a.task_timer_wakeups_bin_2, s[i + 1].sfi - s[i].sfi);
	}
	return 0;
}
