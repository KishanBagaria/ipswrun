// Explicitly joining a CoreAudio work interval depends on the calling
// thread's time constraint. Restore timesharing before printing.
#include <errno.h>
#include <mach/mach.h>
#include <mach/thread_policy.h>
#include <stdio.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static int join(mach_port_t port) {
	return syscall(499, 5, (uint64_t)port, NULL, (size_t)0) < 0 ? errno : 0;
}

int main(void) {
	struct {
		uint64_t id;
		mach_port_t port;
		uint32_t flags;
	} interval = {.flags = 0x10000007}; // CoreAudio, unrestricted group, joinable
	if (syscall(499, 4, (uint64_t)0, &interval, sizeof interval)) return 1;
	thread_t self = mach_thread_self();
	int before = join(interval.port);
	thread_time_constraint_policy_data_t rt = {0, 6000, 12000, TRUE};
	thread_extended_policy_data_t share = {.timeshare = TRUE};
	if (thread_policy_set(self, THREAD_TIME_CONSTRAINT_POLICY, (thread_policy_t)&rt,
	    THREAD_TIME_CONSTRAINT_POLICY_COUNT)) return 2;
	int during = join(interval.port);
	int leave = join(MACH_PORT_NULL);
	if (thread_policy_set(self, THREAD_EXTENDED_POLICY, (thread_policy_t)&share,
	    THREAD_EXTENDED_POLICY_COUNT)) return 3;
	int after = join(interval.port);
	printf("before %d during %d leave %d after %d\n", before, during, leave, after);
	return 0;
}
