// Read the calling task's memorystatus dirty time through both entry
// formats. Only compare durations and changes, never exact timestamps.
#include <errno.h>
#include <mach/mach_time.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

extern int __proc_info(int, int, int, uint64_t, void *, int);
enum { dirtyControl = 8, track = 1, set = 2, get = 3, capacity = 64 };
static int entries;

static int control(int flavor, int value) {
	int r = __proc_info(dirtyControl, getpid(), flavor, value, NULL, 0);
	return r < 0 ? -errno : r;
}

static int64_t sample(int cmd) {
	int n = entries;
	int64_t data[capacity * 11];
	memset(data, 0xff, sizeof data);
	if (syscall(373, cmd, getpid(), data, &n) || n != entries) exit(2);
	int64_t *v = data + (n - 1) * (cmd == 1 ? 6 : 11);
	if (v[0] != v[1] || v[2] || v[3] != INT64_MAX || v[4] || v[5] <= 0) exit(3);
	if (cmd == 4 && (v[6] != -1 || v[7] || v[8] || v[9] || v[10])) exit(4);
	return v[0];
}

int main(void) {
	struct { char name[32], group[32], units[32]; } table[capacity];
	int n = capacity;
	if (syscall(373, 2, table, &n, NULL) || n < 1 || n > capacity) return 1;
	for (int i = 0; i < n; i++) {
		if (!strcmp(table[i].name, "memorystatus_dirty_time") && !strcmp(table[i].units, "ns"))
			entries = i + 1;
	}
	if (!entries) return 1;
	mach_timebase_info_data_t tb;
	if (mach_timebase_info(&tb)) return 1;
	int64_t initial = sample(1);
	if (control(track, 1)) return 5;
	printf("tracked %d starts zero %d\n", control(get, 0), !initial && !sample(4));

	uint64_t start = mach_absolute_time();
	if (control(set, 1) || usleep(3000)) return 6;
	int64_t first = sample(1);
	if (usleep(3000)) return 6;
	int64_t second = sample(4);
	int again = control(set, 1), state = control(get, 0);
	if (usleep(3000) || control(set, 0)) return 7;
	int64_t clean = sample(1);
	uint64_t elapsed = (mach_absolute_time() - start) * tb.numer / tb.denom;
	printf("dirty %d repeat %d grew %d settled %d bounded %d\n", state, again,
	       first >= 1000000 && second - first >= 1000000, clean - second >= 1000000,
	       (uint64_t)clean <= elapsed);

	again = control(set, 0);
	if (usleep(3000)) return 8;
	printf("clean %d repeat %d stable %d\n", control(get, 0), again, sample(4) == clean);
	if (control(set, 1) || usleep(3000) || control(set, 0)) return 9;
	int64_t final = sample(4);
	printf("second interval accumulated %d formats agree %d\n",
	       final - clean >= 1000000, final == sample(1));
	return 0;
}
