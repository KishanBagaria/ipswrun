// Check the task accounting flavors used by top on the caller's own task.
#include <mach/mach.h>
#include <mach/task_policy.h>
#include <stdio.h>
#include <unistd.h>

extern int task_read_for_pid(mach_port_name_t, int, mach_port_name_t *);

static void query(task_t task, int flavor, unsigned room) {
	integer_t words[128] = {0};
	mach_msg_type_number_t count = room;
	int kr = task_info(task, flavor, words, &count);
	printf("flavor %d room %u result %d count %u\n", flavor, room, kr, count);
}

int main(void) {
	task_t task = mach_task_self(), read = 0;
	if (task_read_for_pid(task, getpid(), &read)) return 1;
	unsigned sizes[][2] = {{1,8},{2,8},{7,8},{21,12},{23,36}};
	for (int i = 0; i < 5; i++) {
		unsigned f = sizes[i][0], n = sizes[i][1];
		query(read, f, n-1);
		if (f == 7) continue;
		query(read, f, n);
		query(read, f, 100);
	}
	task_events_info_data_t before, after;
	mach_msg_type_number_t count = TASK_EVENTS_INFO_COUNT;
	if (task_info(read, TASK_EVENTS_INFO, (task_info_t)&before, &count)) return 1;
	getuid();
	if (task_info(read, TASK_EVENTS_INFO, (task_info_t)&after, &count)) return 1;
	printf("events sent %d received %d mach %d unix %d\n",
	       after.messages_sent > before.messages_sent, after.messages_received > before.messages_received,
	       after.syscalls_mach > before.syscalls_mach, after.syscalls_unix > before.syscalls_unix);
	task_category_policy_data_t category = {0};
	boolean_t usual = FALSE;
	count = TASK_CATEGORY_POLICY_COUNT;
	int kr = task_policy_get(read, TASK_CATEGORY_POLICY, (task_policy_t)&category, &count, &usual);
	printf("category %d count %u\n", kr, count);
	for (count = 15; count <= 16; count++) {
		integer_t state[16] = {0};
		mach_msg_type_number_t n = count;
		usual = FALSE;
		kr = task_policy_get(read, 4, state, &n, &usual);
		printf("policy state %u result %d\n", count, kr);
	}
	mach_port_deallocate(task, read);
	return 0;
}
