// Compare the caller's two task kernel memory interfaces while faulting
// sparse anonymous pages in different leaf tables.
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static uint64_t sample(unsigned room, int *result, unsigned *count) {
	uint64_t data[5] = {0, 0, 0, 0, 123};
	*count = room;
	*result = task_info(mach_task_self(), TASK_KERNELMEMORY_INFO, (task_info_t)data, count);
	if (data[4] != 123 || data[1] || data[2] || data[3]) return 0;
	return data[0];
}

static int matches(int cmd) {
	int stride = cmd == 1 ? 6 : 11, n = 3, r;
	int64_t data[34] = {0};
	unsigned count;
	data[n * stride] = 123;
	if (syscall(373, cmd, getpid(), data, &n) || n != 3 || data[n * stride] != 123) return 0;
	uint64_t bytes = sample(8, &r, &count);
	if (r || count != 8 || !bytes) return 0;
	for (int i = 1; i <= 2; i++) {
		int64_t *e = data + stride * i;
		if (e[0] != (i == 1 ? bytes : 0) || e[0] != e[1] || e[2] || e[3] != INT64_MAX ||
		    e[4] || e[5] <= 0 || (cmd == 4 && e[6] != -1)) return 0;
	}
	return 1;
}

int main(void) {
	int r;
	unsigned count;
	for (int room = 0; room <= 9; room += room ? 1 : 7) {
		uint64_t bytes = sample(room, &r, &count);
		printf("room %d result %d count %u positive %d\n", room, r, count, bytes > 0);
	}
	printf("ledger v1 %d v2 %d\n", matches(1), matches(4));
	size_t span = 32UL << 20;
	volatile char *p = mmap(NULL, 4 * span, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	if (p == MAP_FAILED) return 1;
	uint64_t before = sample(8, &r, &count);
	for (int i = 0; i < 4; i++) p[i * span] = 1;
	uint64_t during = sample(8, &r, &count);
	int agree = matches(1) && matches(4);
	if (munmap((void *)p, 4 * span)) return 2;
	uint64_t after = sample(8, &r, &count);
	printf("grew %d whole pages %d released %d agree %d\n", during > before,
	    (during - before) % getpagesize() == 0, after < during, agree);
	return 0;
}
