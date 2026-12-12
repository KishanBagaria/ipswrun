// Pages acquired for file writes count against the writing task, once
// per resident file page. Compare the UPL counter with total page grabs.
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

enum { capacity = 64 };
static int total = -1, upl = -1;

struct counts { int64_t all, file; };

static struct counts sample(void) {
	int64_t values[capacity][6];
	int n = upl + 1;
	if (syscall(373, 1, getpid(), values, &n) || n != upl + 1) exit(2);
	if (values[upl][0] != values[upl][1] || values[upl][2]) exit(3);
	return (struct counts){values[total][0], values[upl][0]};
}

int main(void) {
	struct { char name[32], group[32], units[32]; } table[capacity];
	int n = capacity;
	if (syscall(373, 2, table, &n, NULL) || n < 1 || n > capacity) return 1;
	for (int i = 0; i < n; i++) {
		if (!strcmp(table[i].name, "pages_grabbed")) total = i;
		if (!strcmp(table[i].name, "pages_grabbed_upl")) upl = i;
	}
	if (total < 0 || upl <= total) return 1;
	char path[1024];
	snprintf(path, sizeof path, "%s/uplledger.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	int fd = mkstemp(path);
	if (fd < 0) return 1;
	int other = open(path, O_RDWR);
	if (other < 0) return 1;
	size_t pg = getpagesize();
	struct counts c[16];
	int i = 0;
	c[i++] = sample();
	if (pwrite(fd, "x", 1, 0) != 1) return 4;
	c[i++] = sample();
	if (write(other, "y", 1) != 1) return 4;
	c[i++] = sample();
	if (ftruncate(fd, 6 * pg)) return 4;
	c[i++] = sample();
	if (pwrite(fd, "ab", 2, 2 * pg - 1) != 2) return 4;
	c[i++] = sample();
	if (pwrite(other, "a", 1, pg + 9) != 1) return 4;
	c[i++] = sample();
	if (ftruncate(fd, pg + 1)) return 4;
	c[i++] = sample();
	if (pwrite(other, "b", 1, pg) != 1) return 4;
	c[i++] = sample();
	if (pwrite(fd, "x", 1, 2 * pg) != 1) return 4;
	c[i++] = sample();
	if (truncate(path, 0) || pwrite(other, "x", 1, 0) != 1) return 4;
	c[i++] = sample();
	int empty = open(path, O_WRONLY | O_TRUNC);
	if (empty < 0 || write(empty, "x", 1) != 1) return 4;
	c[i++] = sample();
	if (ftruncate(fd, 0) || write(empty, "x", 1) != 1) return 4;
	c[i++] = sample();
	const char *steps[] = {"first", "other fd", "grow", "cross", "repeat", "shrink",
	                       "retained", "discarded", "truncate", "open trunc", "ftruncate"};
	for (int j = 1; j < i; j++) {
		int64_t pages = c[j].file - c[j-1].file;
		printf("%s upl %lld included %d\n", steps[j-1], pages, c[j].all - c[j-1].all >= pages);
	}
	close(empty);
	close(other);
	close(fd);
	return unlink(path);
}
