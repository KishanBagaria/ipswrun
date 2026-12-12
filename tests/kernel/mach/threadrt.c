// Query only the calling thread. Return to timesharing before printing
// or doing any other work, including on unsuccessful queries.
#include <mach/mach.h>
#include <mach/thread_policy.h>
#include <stdio.h>
#include <unistd.h>

static thread_t self;

static void restore(void) {
	thread_extended_policy_data_t share = {.timeshare = TRUE};
	if (thread_policy_set(self, THREAD_EXTENDED_POLICY, (thread_policy_t)&share,
	    THREAD_EXTENDED_POLICY_COUNT) != KERN_SUCCESS) _exit(2);
}

static void query(const char *what, thread_policy_t words, unsigned count, unsigned room, boolean_t usual) {
	integer_t result[17];
	for (unsigned i = 0; i < 17; i++) result[i] = -7;
	kern_return_t set = words ? thread_policy_set(self, THREAD_TIME_CONSTRAINT_POLICY, words, count) : -1;
	kern_return_t get = thread_policy_get(self, THREAD_TIME_CONSTRAINT_POLICY, result, &room, &usual);
	if (set == KERN_SUCCESS) restore();
	printf("%s set %d get %d count %u default %d values %d %d %d %d\n", what, set, get, room, usual,
	       result[0], result[1], result[2], result[3]);
	if (room > 4) {
		int zero = 1;
		for (unsigned i = 4; i < room; i++) zero &= result[i] == 0;
		printf("extra words zero %d sentinel %d\n", zero, result[16]);
	}
}

static void info(void) {
	integer_t words[4] = {0, 6000, 12000, 1};
	integer_t rr[5] = {0}, share = -1;
	struct thread_extended_info ext = {0};
	mach_msg_type_number_t n = 5, n2 = THREAD_EXTENDED_INFO_COUNT, n3 = 1;
	boolean_t usual = FALSE;
	kern_return_t set = thread_policy_set(self, THREAD_TIME_CONSTRAINT_POLICY, words, 4);
	if (set != KERN_SUCCESS) _exit(3);
	kern_return_t r = thread_info(self, THREAD_SCHED_RR_INFO, rr, &n);
	kern_return_t e = thread_info(self, THREAD_EXTENDED_INFO, (thread_info_t)&ext, &n2);
	kern_return_t g = thread_policy_get(self, THREAD_EXTENDED_POLICY, &share, &n3, &usual);
	restore();
	printf("RR %d values %d %d %d %d %d extended %d policy %d priority %d max %d sharing %d/%d default %d\n",
	       r, rr[0], rr[1], rr[2], rr[3], rr[4], e, ext.pth_policy, ext.pth_priority, ext.pth_maxpriority, g, share, usual);
}

int main(void) {
	self = mach_thread_self();
	integer_t midi[] = {0, 6000, 12000, 1, 0};
	query("initial", NULL, 0, 4, FALSE);
	query("short get", NULL, 0, 3, FALSE);
	query("large get", NULL, 0, 17, FALSE);
	query("short set", midi, 3, 4, FALSE);
	query("constraint", (integer_t[]){0, 6000, 5999, 1}, 4, 4, FALSE);
	query("below", (integer_t[]){0, 1199, 2400, 1}, 4, 4, FALSE);
	query("minimum", (integer_t[]){0, 1200, 2400, 1}, 4, 4, FALSE);
	query("maximum", (integer_t[]){0, 1200000, 1200000, 1}, 4, 4, FALSE);
	query("above", (integer_t[]){0, 1200001, 1200001, 1}, 4, 4, FALSE);
	query("rounded", (integer_t[]){48000, 2400, 12001, 0}, 4, 4, FALSE);
	query("capped", (integer_t[]){0, 6000, 3000000, 1}, 4, 4, FALSE);
	query("default", midi, 4, 4, TRUE);
	query("extra", midi, 5, 5, FALSE);
	query("requested", midi, 4, 4, FALSE);
	info();
	query("restored", NULL, 0, 4, FALSE);
	mach_port_deallocate(mach_task_self(), self);
	return 0;
}
