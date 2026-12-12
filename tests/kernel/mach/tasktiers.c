// Base QoS can be changed one tier at a time. Suppression has its own
// tier fields and defaults. Only the caller's policy changes.
#include <mach/mach.h>
#include <mach/task_policy.h>
#include <stdio.h>

static void get(int flavor, int room, boolean_t def) {
	integer_t data[16] = {0};
	mach_msg_type_number_t n = room;
	int r = task_policy_get(mach_task_self(), flavor, data, &n, &def);
	printf("get %d/%d default %d: %d", flavor, room, def, r);
	if (!r) {
		printf(" %u words", n);
		for (unsigned i = 0; i < n; i++) printf(" %x", data[i]);
	}
	putchar('\n');
}

static void set(int flavor, int n, integer_t *data) {
	int r = task_policy_set(mach_task_self(), flavor, data, n);
	printf("set %d/%d: %d\n", flavor, n, r);
	get(flavor == 3 ? 3 : 8, flavor == 3 ? 16 : 2, FALSE);
}

int main(void) {
	integer_t tiers[2] = {0xff0002, 0xfe0003};
	set(10, 1, tiers);
	set(10, 2, tiers);
	set(11, 2, tiers);
	tiers[0] = 1;
	set(11, 2, tiers);
	tiers[0] = 0xff0004;
	tiers[1] = 1;
	set(10, 2, tiers);
	get(8, 2, TRUE);
	get(9, 2, TRUE);
	get(8, 4, FALSE);
	get(10, 2, FALSE);
	get(11, 2, FALSE);
	integer_t suppression[16] = {2, 2, 0xff0003, 2, 2, 2, 0xfe0005, 2, 2};
	get(3, 15, FALSE);
	set(3, 15, suppression);
	set(3, 16, suppression);
	get(3, 16, TRUE);
	suppression[2] = 99;
	set(3, 16, suppression);
	set(3, 16, (integer_t[16]){0});
	return 0;
}
