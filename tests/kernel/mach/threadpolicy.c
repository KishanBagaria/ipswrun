// How a thread is to be scheduled, as it may say itself (thread_policy_set, thread_policy_get):
// how much it matters beside the task's other threads, and whether it shares time. It says
// what each call answers and what the thread is then said to be scheduled at (thread_info),
// and never how long anything took. It prints the same natively on a Mac as under ipswrun.
#include <mach/mach.h>
#include <mach/thread_policy.h>
#include <pthread.h>
#include <stdio.h>

static void scheduled(thread_t thread) {
	integer_t ts[5] = {-7, -7, -7, -7, -7};
	mach_msg_type_number_t count = POLICY_TIMESHARE_INFO_COUNT;
	kern_return_t r = thread_info(thread, THREAD_SCHED_TIMESHARE_INFO, ts, &count);
	struct thread_extended_info more = {0};
	count = THREAD_EXTENDED_INFO_COUNT;
	kern_return_t e = thread_info(thread, THREAD_EXTENDED_INFO, (thread_info_t)&more, &count);
	struct thread_basic_info basic = {0};
	count = THREAD_BASIC_INFO_COUNT;
	thread_info(thread, THREAD_BASIC_INFO, (thread_info_t)&basic, &count);
	printf(" [as one sharing time: %d", r);
	if (!r)
		printf(", at most %d, set to %d, held down %d", ts[0], ts[1], ts[3]);
	printf("; at length: %d, policy %d, set to %d, at most %d; in short: policy %d]", e, more.pth_policy, more.pth_priority, more.pth_maxpriority, basic.policy);
}

static void matters(thread_t thread, const char *what, int importance, int words) {
	thread_precedence_policy_data_t p = {importance}, got = {-77};
	kern_return_t r = thread_policy_set(thread, THREAD_PRECEDENCE_POLICY, (thread_policy_t)&p, words);
	mach_msg_type_number_t count = THREAD_PRECEDENCE_POLICY_COUNT;
	boolean_t usual = FALSE;
	kern_return_t g = thread_policy_get(thread, THREAD_PRECEDENCE_POLICY, (thread_policy_t)&got, &count, &usual);
	printf("%s: %d; read back: %d, %d, %u words, the usual %d;", what, r, g, got.importance, count, usual);
	scheduled(thread);
	printf("\n");
}

static void shares(thread_t thread, const char *what, int timeshare, int words) {
	thread_extended_policy_data_t p = {timeshare}, got = {-77};
	kern_return_t r = thread_policy_set(thread, THREAD_EXTENDED_POLICY, (thread_policy_t)&p, words);
	mach_msg_type_number_t count = THREAD_EXTENDED_POLICY_COUNT;
	boolean_t usual = FALSE;
	kern_return_t g = thread_policy_get(thread, THREAD_EXTENDED_POLICY, (thread_policy_t)&got, &count, &usual);
	printf("%s: %d; read back: %d, sharing %d, %u words, the usual %d;", what, r, g, got.timeshare, count, usual);
	scheduled(thread);
	printf("\n");
}

static void *other(void *arg) {
	thread_t self = mach_thread_self();
	printf("a thread made by the first, as it is:");
	scheduled(self);
	printf("\n");
	matters(self, "said to matter 10 more", 10, 1);
	return NULL;
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	thread_t self = mach_thread_self();
	thread_precedence_policy_data_t got = {-77};
	mach_msg_type_number_t count = THREAD_PRECEDENCE_POLICY_COUNT;
	boolean_t usual = FALSE;
	kern_return_t r = thread_policy_get(self, THREAD_PRECEDENCE_POLICY, (thread_policy_t)&got, &count, &usual);
	printf("how much the first thread matters, before anything is said: %d, %d, the usual %d;", r, got.importance, usual);
	scheduled(self);
	usual = TRUE, got.importance = -77;
	r = thread_policy_get(self, THREAD_PRECEDENCE_POLICY, (thread_policy_t)&got, &count, &usual);
	printf("\nthe usual asked for: %d, %d, the usual %d", r, got.importance, usual);
	count = 0;
	r = thread_policy_get(self, THREAD_PRECEDENCE_POLICY, (thread_policy_t)&got, &count, &usual);
	printf("; with room for no word: %d\n", r);
	matters(self, "said to matter 19 more", 19, 1);
	matters(self, "5 less", -5, 1);
	matters(self, "100 more", 100, 1);
	matters(self, "100 less", -100, 1);
	matters(self, "said with no word", 7, 0);
	matters(self, "said with two words", 3, 2);
	matters(self, "as much as any", 0, 1);
	shares(self, "said not to share time", 0, 1);
	matters(self, "and to matter 4 more", 4, 1);
	shares(self, "said to share time again", 1, 1);
	shares(self, "said with no word, which is to share", 0, 0);
	matters(self, "as much as any", 0, 1);
	integer_t words[4] = {0};
	printf("a kind of saying there is not (99), set: %d", thread_policy_set(self, 99, words, 4));
	count = 4;
	usual = FALSE;
	printf("; read: %d; said of the task's port: %d\n", thread_policy_get(self, 99, words, &count, &usual), thread_policy_set(mach_task_self(), THREAD_PRECEDENCE_POLICY, words, 1));
	pthread_t thread;
	pthread_create(&thread, NULL, other, NULL);
	pthread_join(thread, NULL);
	return 0;
}
