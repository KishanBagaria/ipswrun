// Compare ledger V1, V2 and rusage for buffered writes on internal storage.
// APFS metadata charges vary between runs and also count as logical writes.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

extern int proc_pid_rusage(int, int, rusage_info_t *);

enum { capacity = 128 };
static int entries;
struct counts { int64_t credit, debit; };

static struct counts sample(void) {
	int64_t v1[capacity][6], v2[capacity][11];
	int n = entries;
	if (syscall(373, 1, getpid(), v1, &n) || n != entries ||
	    syscall(373, 4, getpid(), v2, &n) || n != entries) exit(2);
	for (int i = n - 8; i < n; i++) {
		int64_t *v = v2[i];
		if (i < n - 4 && (v[1] < 0 || v[2])) exit(3);
		if (memcmp(v1[i], v, 5 * sizeof *v) || v1[i][5] <= 0 || v[5] <= 0 ||
		    v[0] != v[1] - v[2] || v[3] != INT64_MAX || v[4] ||
		    v[6] != -1 || v[7] || v[8] || v[9] || v[10]) exit(3);
	}
	struct rusage_info_v4 ru;
	if (proc_pid_rusage(getpid(), 4, (rusage_info_t *)&ru)) exit(4);
	if (ru.ri_logical_writes != v2[n-3][0] || ru.ri_diskio_byteswritten != v2[n-4][0] ||
	    v2[n-4][2] || v2[n-2][1] || v2[n-2][2] || v2[n-1][2]) exit(5);
	return (struct counts){v2[n-3][1] - v2[n-1][1], v2[n-3][2]};
}

int main(void) {
	struct { char name[32], group[32], units[32]; } table[capacity];
	int n = capacity;
	if (syscall(373, 2, table, &n, NULL) || n < 8 || n > capacity) return 1;
	const char *names[] = {"cpu_time_billed_to_me", "cpu_time_billed_to_others",
	                       "energy_billed_to_me", "energy_billed_to_others",
	                       "physical_writes", "logical_writes", "logical_writes_to_external", "fs_metadata_writes"};
	const char *units[] = {"ns", "ns", "nj", "nj", "bytes", "bytes", "bytes", "bytes"};
	for (int i = 0; i < 8; i++) {
		if (strcmp(table[n-8+i].name, names[i]) || strcmp(table[n-8+i].units, units[i])) return 1;
	}
	entries = n;
	char path[1024];
	snprintf(path, sizeof path, "%s/writeledger.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	int fd = mkstemp(path);
	if (fd < 0) return 6;
	int pg = getpagesize();
	struct counts c[16];
	int i = 0;
	c[i++] = sample();
	if (write(fd, "a", 1) != 1) return 7;
	c[i++] = sample();
	if (pwrite(fd, "b", 1, 0) != 1) return 7;
	c[i++] = sample();
	if (write(fd, "c", 1) != 1) return 7;
	c[i++] = sample();
	if (ftruncate(fd, 6 * pg)) return 7;
	c[i++] = sample();
	if (pwrite(fd, "de", 2, 4 * pg - 1) != 2) return 7;
	c[i++] = sample();
	if (pwrite(fd, "de", 2, 4 * pg - 1) != 2) return 7;
	c[i++] = sample();
	if (fsync(fd)) return 7;
	c[i++] = sample();
	if (pwrite(fd, "f", 1, 0) != 1) return 7;
	c[i++] = sample();
	if (pwrite(fd, "h", 1, pg) != 1) return 7;
	c[i++] = sample();
	if (ftruncate(fd, 1)) return 7;
	c[i++] = sample();
	if (ftruncate(fd, 0)) return 7;
	c[i++] = sample();
	if (pwrite(fd, "g", 1, 0) != 1) return 7;
	c[i++] = sample();
	if (close(fd) || unlink(path)) return 8;
	const char *steps[] = {"first", "overwrite", "append", "grow", "cross", "repeat",
	                       "fsync", "cached", "hole", "shrink", "truncate", "rewrite"};
	for (int j = 1; j < i; j++)
		printf("%s credit %lld debit %lld\n", steps[j-1],
		       c[j].credit - c[j-1].credit, c[j].debit - c[j-1].debit);
	return 0;
}
