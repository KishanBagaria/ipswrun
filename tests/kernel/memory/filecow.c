// mincore of private file pages. Volatile accesses make the read and
// same-byte writes observable even with compiler optimizations enabled.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static void report(const char *what, const void *page) {
	unsigned char v = 0;
	if (mincore(page, 1, (char *)&v)) {
		perror("mincore");
		exit(2);
	}
	printf("%s %02x\n", what, v);
}

int main(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/filecow.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	int fd = mkstemp(path);
	if (fd < 0 || unlink(path)) return 1;
	size_t pg = getpagesize(), len = 4 * pg;
	char *data = malloc(len);
	if (!data) return 1;
	memset(data, 'a', len);
	if (write(fd, data, len) != (ssize_t)len || fsync(fd)) return 1;
	free(data);
	char *m = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	if (m == MAP_FAILED) return 1;
	volatile char *v = m;
	v[pg] = 'a';
	report("first touch write", m + pg);
	if (v[0] != 'a') return 1;
	report("read", m);
	v[0] = 'a';
	report("same byte", m);
	if (mprotect(m, pg, PROT_NONE)) return 1;
	report("copy inaccessible", m);
	if (mprotect(m, pg, PROT_READ)) return 1;
	report("copy read-only", m);
	if (pread(fd, m + 2 * pg, 1, 0) != 1) return 1;
	report("kernel same byte", m + 2 * pg);
	if (mprotect(m + 3 * pg, pg, PROT_READ) || v[3 * pg] != 'a') return 1;
	report("read-only", m + 3 * pg);
	if (mprotect(m + 3 * pg, pg, PROT_READ | PROT_WRITE)) return 1;
	report("write enabled", m + 3 * pg);
	v[3 * pg] = 'b';
	report("changed", m + 3 * pg);
	v[3 * pg] = 'a';
	report("restored", m + 3 * pg);
	return munmap(m, len) || close(fd);
}
