// THREAD_SCHED_RR_INFO describes a fixed-priority thread. Change only
// this thread's extended and precedence policies, then restore them.
#include <mach/mach.h>
#include <mach/thread_policy.h>
#include <stdio.h>

static void report(thread_t self, const char *label, mach_msg_type_number_t room) {
	integer_t words[POLICY_RR_INFO_COUNT + 1];
	for (unsigned i = 0; i < POLICY_RR_INFO_COUNT + 1; i++) words[i] = -7;
	mach_msg_type_number_t count = room;
	kern_return_t kr = thread_info(self, THREAD_SCHED_RR_INFO, words, &count);
	printf("%s room %u result %d count %u", label, room, kr, count);
	for (unsigned i = 0; i < POLICY_RR_INFO_COUNT + 1; i++) printf(" %d", words[i]);
	puts("");
}

static kern_return_t share(thread_t self, boolean_t timeshare) {
	thread_extended_policy_data_t policy = {.timeshare = timeshare};
	return thread_policy_set(self, THREAD_EXTENDED_POLICY, (thread_policy_t)&policy, THREAD_EXTENDED_POLICY_COUNT);
}

int main(void) {
	thread_t self = mach_thread_self();
	const mach_msg_type_number_t n = POLICY_RR_INFO_COUNT;
	report(self, "initial", n - 1);
	report(self, "initial", n);
	if (share(self, FALSE)) return 1;
	report(self, "fixed", n - 1);
	report(self, "fixed", n);
	report(self, "fixed", n + 1);
	int values[] = {-5, 4, 0};
	for (unsigned i = 0; i < sizeof values / sizeof *values; i++) {
		thread_precedence_policy_data_t policy = {.importance = values[i]};
		if (thread_policy_set(self, THREAD_PRECEDENCE_POLICY, (thread_policy_t)&policy,
		    THREAD_PRECEDENCE_POLICY_COUNT)) return 2;
		printf("importance %d ", values[i]);
		report(self, "fixed", n);
	}
	if (share(self, TRUE)) return 3;
	report(self, "timeshare", n);
	mach_port_deallocate(mach_task_self(), self);
	return 0;
}
