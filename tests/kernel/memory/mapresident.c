// mincore looks at the VM object, including stores through other mappings.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

static int size;
static void check(int result) {
	if (result < 0) { perror("mapresident"); exit(1); }
}
static void ask(const char *name, volatile char *addr, int pages) {
	unsigned char vec[5] = {0};
	check(mincore((void *)addr, pages * size, (char *)vec));
	printf("%s", name);
	for (int i = 0; i < pages; i++) printf(" %02x", vec[i]);
	putchar('\n');
}

int main(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/resident.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	int fd = mkstemp(path);
	check(fd);
	size = getpagesize();
	check(ftruncate(fd, 4 * size));
	for (int i = 0; i < 4; i++) check(pwrite(fd, "x", 1, i * size));
	check(fsync(fd));
	volatile char *all = mmap(NULL, 5 * size, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
	volatile char *mid = mmap(NULL, size, PROT_READ|PROT_WRITE, MAP_SHARED, fd, size);
	volatile char *anon = mmap(NULL, 3 * size, PROT_READ|PROT_WRITE, MAP_ANON|MAP_SHARED, -1, 0);
	if (all == MAP_FAILED || mid == MAP_FAILED || anon == MAP_FAILED) return 2;
	ask("anon", anon, 3);
	(void)anon[0];
	anon[size] = 0;
	ask("anon touched", anon, 3);
	ask("file", all, 5);
	(void)all[0];
	ask("read", all, 5);
	mid[0] = 'x';
	ask("alias store", all, 5);
	ask("writer", mid, 1);
	check(msync((void *)(all+size), 1, MS_SYNC));
	ask("sync", all, 5);
	mid[0] = 1;
	ask("modified", mid, 1);
	check(fsync(fd));
	ask("fsync", mid, 1);
	(void)mid[0];
	ask("reread", mid, 1);
	check(pwrite(fd, "a", 1, 2*size));
	ask("pwrite", all, 5);
	(void)all[2*size];
	ask("read back", all, 5);
	check(fsync(fd));
	ask("fsync again", all, 5);
	check(pwrite(fd, "b", 1, 3 * size));
	ask("dirty last", all, 5);
	check(msync((void *)(all + 3 * size), size, MS_SYNC));
	ask("synced last", all, 5);
	check(ftruncate(fd, size));
	ask("truncate", all, 5);
	check(munmap((void *)mid, size));
	check(munmap((void *)all, 5 * size));
	check(munmap((void *)anon, 3 * size));
	check(close(fd));
	return unlink(path);
}
