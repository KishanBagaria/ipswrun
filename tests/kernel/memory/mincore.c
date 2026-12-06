// mincore: what the kernel says of a page, of the kinds of page whose answer does not hang on
// what else the machine has done: memory of no file, touched and not, no memory at all, and a
// file's and the shared cache's that the process has written.
#include <errno.h>
#include <fcntl.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static void ask(const char *what, const void *addr, size_t len) {
	unsigned char vec[8];
	memset(vec, 0xee, sizeof vec);
	errno = 0;
	int r = mincore(addr, len, (char *)vec);
	printf("%s: %d (errno %d) %02x %02x %02x %02x\n", what, r, errno, vec[0], vec[1], vec[2], vec[3]);
}

static const int constant = 5;

int main(void) {
	size_t pg = getpagesize();
	char *fresh = mmap(0, 4 * pg, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	ask("fresh", fresh, 1);
	ask("fresh, three pages", fresh + pg, 3 * pg);
	char *m = mmap(0, 8 * pg, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	for (int i = 0; i < 4; i++) m[i * pg + 9] = 1;
	ask("written", m, 1);
	ask("three written pages", m + pg, 3 * pg);
	ask("eight bytes inside a written page", m + 2 * pg + 100, 8);
	ask("eight bytes across two written pages", m + 2 * pg - 4, 8);
	ask("a page and a byte", m, pg + 1);
	ask("no length", m + 2 * pg, 0);
	ask("a tagged address", (void *)((unsigned long)m | 0x5aul << 56), 1);
	mprotect(m + 2 * pg, pg, PROT_NONE);
	ask("written, then not to be touched", m + 2 * pg, 1);
	mprotect(m + 2 * pg, pg, PROT_READ);
	ask("written, then to be read only", m + 2 * pg, 1);
	munmap(m + 3 * pg, pg);
	ask("unmapped", m + 3 * pg, 1);
	ask("written and unmapped", m + 2 * pg, 2 * pg);
	ask("address 0", (void *)0, 1);
	ask("address 16", (void *)16, 8);
	errno = 0;
	int r = mincore(m, 1, (char *)1);
	printf("bytes that are no memory: %d (errno %d)\n", r, errno);
	errno = 0;
	r = mincore(m, 1, (char *)&constant);
	printf("bytes that are read only: %d (errno %d)\n", r, errno);
	errno = 0;
	r = mincore(m, 0, (char *)1);
	printf("no length and bytes that are no memory: %d (errno %d)\n", r, errno);
	errno = 0;
	r = mincore((void *)~0ul, 8, m + pg);
	printf("an address at the top: %d (errno %d)\n", r, errno);
	errno = 0;
	r = mincore(m, ~0ul, m + pg);
	printf("a length to the top: %d (errno %d)\n", r, errno);
	ask("an address past any a process has", (void *)0x7fffffffffff, 8);
	char *heap = malloc(64);
	strcpy(heap, "something");
	ask("the heap, in use", heap, 8);
	int local = 3;
	ask("the stack", &local, 8);
	// What SQLite asks of a handle and of where the handle's first word leads, which is its
	// own written data in the shared cache.
	sqlite3 *db = 0;
	sqlite3_open(":memory:", &db);
	ask("a database's handle", db, 8);
	ask("where its first word leads", *(void **)db, 8);
	sqlite3_close(db);
	// A file's page, written for the process alone.
	int fd = open("/usr/share/dict/words", O_RDONLY);
	char *f = mmap(0, 4 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	f[pg] ^= 1;
	ask("a file's page, written", f + pg, 1);
	return 0;
}
