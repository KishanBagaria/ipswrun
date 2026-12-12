// Read the per-task template and the caller's own ledger. No writable
// limit argument is supplied.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static int ledger(int cmd, uintptr_t arg, void *out, int *count) {
	int r = syscall(373, cmd, arg, out, count);
	return r < 0 ? errno : 0;
}

static void entry(int cmd, int pid) {
	int n = 1;
	int64_t data[12];
	memset(data, 0xff, sizeof data);
	int r = ledger(cmd, pid, data, &n);
	printf("entry %d result %d count %d balance %d limit %d refill %d max %d boundary %d\n",
	    cmd, r, n, data[0] >= 0 && data[0] == data[1] && data[2] == 0,
	    data[3] == INT64_MAX, data[4] == 0 && data[5] > 0, data[6] == -1,
	    data[cmd == 1 ? 6 : 11] == -1);
	n = 0;
	printf("empty %d missing %d bad count %d\n", ledger(cmd, pid, NULL, &n),
	    ledger(cmd, INT32_MAX, data, &n), ledger(cmd, INT32_MAX, data, NULL));
	n = -1;
	printf("negative %d before lookup %d\n", ledger(cmd, pid, data, &n),
	    ledger(cmd, INT32_MAX, data, &n));
	n = 1;
	printf("bad out %d\n", ledger(cmd, pid, NULL, &n));
}

int main(void) {
	int pid = getpid();
	printf("unknown %d negative %d limit %d\n", ledger(5, pid, NULL, NULL),
	    ledger(-1, pid, NULL, NULL), ledger(3, INT32_MAX, NULL, NULL));
	printf("info invalid %d missing %d\n", ledger(0, pid, NULL, NULL),
	    ledger(0, INT32_MAX, NULL, NULL));
	struct {char name[32], group[32], units[32];} items[5] = {0};
	int n = 5;
	int r = ledger(2, (uintptr_t)items, &n, NULL);
	printf("template %d count %d\n", r, n);
	for (int i = 0; i < n && i < 5; ++i)
		printf("%s %s %s\n", items[i].name, items[i].group, items[i].units);
	n = -1;
	printf("template negative %d bad count %d\n", ledger(2, 0, &n, NULL), ledger(2, 0, NULL, NULL));
	n = 0;
	printf("template empty %d\n", ledger(2, 0, &n, NULL));
	n = 1;
	printf("template bad out %d\n", ledger(2, 0, &n, NULL));
	struct {char name[32]; int64_t id, count;} info = {0}, again = {0};
	if (ledger(0, pid, &info, NULL) || ledger(0, pid, &again, NULL)) return 1;
	printf("info %s stable %d\n", info.name, info.id == again.id && info.id > 0);
	struct {char name[32], group[32], units[32];} table[256] = {0};
	n = 256;
	if (ledger(2, (uintptr_t)table, &n, NULL) || n < 1 || n > 256) return 2;
	printf("all %d matches %d\n", n, info.count == n);
	for (int i = 0; i < n; ++i)
		printf("%s %s %s\n", table[i].name, table[i].group, table[i].units);
	entry(1, pid);
	entry(4, pid);
	return 0;
}
