// Compare both memorystatus priority layouts for the caller only.
// Without privilege even a size query fails before argument validation.
#include <errno.h>
#include <mach/mach_time.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern int memorystatus_control(uint32_t, int32_t, uint32_t, void *, size_t);

static void check(int cmd, int size, int query) {
	struct {
		int32_t pid, priority;
		uint64_t data;
		int32_t limit, state;
		uint64_t start;
		unsigned char reserved[96];
	} entry;
	memset(&entry, 0xa5, sizeof entry);
	errno = 0;
	int rc = memorystatus_control(cmd, getpid(), 0, query ? NULL : &entry, size);
	printf("%d %s %d: %d errno %d", cmd, query ? "query" : "read", size, rc, errno);
	if (rc > 0 && !query) {
		printf(" self %d priority %d data %llu state %#x", entry.pid == getpid(), entry.priority, entry.data, entry.state);
		if (size == 128)
			printf(" time %d reserved %d", entry.start <= mach_absolute_time(),
			       !memcmp(entry.reserved, (char[96]){0}, 96));
		else printf(" bounded %d", entry.reserved[0] == 0xa5);
	}
	putchar('\n');
}

int main(void) {
	for (int cmd = 1; cmd <= 35; cmd += 34) {
		check(cmd, 0, 1);
		check(cmd, 65537, 1);
		check(cmd, 23, 0);
		check(cmd, 24, 0);
		check(cmd, 128, 0);
	}
	return 0;
}
