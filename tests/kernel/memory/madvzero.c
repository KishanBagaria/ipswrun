// madvise(MADV_ZERO), by which malloc has the kernel zero pages it gives out again: what it
// answers and what the memory holds afterwards, of memory of no file, private and shared, of a
// part of it, of memory that may not be written, of a file mapped privately and shared, of a
// range with a gap, and of memory a copy of the process has (fork). It prints the same natively
// on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#define PG 16384
#ifndef MADV_ZERO
#define MADV_ZERO 11
#endif
static const char *held(unsigned char *m, long n) { static char t[4][64]; static int k; char *x = t[k++ % 4]; long z = 0, f = 0; for (long i = 0; i < n; i++) { if (m[i] == 0) z++; else if (m[i] == 0xAB) f++; } if (z == n) return "all zero"; if (f == n) return "as written"; snprintf(x, 64, "%ld zero and %ld as written of %ld", z, f, n); return x; }
static void one(const char *what, unsigned char *m, long n, long from, long len) {
	int r = madvise(m + from, len, MADV_ZERO); int e = errno;
	printf("%s: %s", what, r ? strerror(e) : "0"); printf("; then %s\n", held(m, n));
}
int main(void) {
	setvbuf(stdout, 0, _IONBF, 0);
	unsigned char *m;
	m = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0); memset(m, 0xAB, 4 * PG); one("private memory, all of it", m, 4 * PG, 0, 4 * PG);
	m = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0); memset(m, 0xAB, 4 * PG); one("the two pages in the middle", m, 4 * PG, PG, 2 * PG);
	m = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0); memset(m, 0xAB, 4 * PG); one("from the middle of a page for a page", m, 4 * PG, PG + 100, PG);
	m = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0); memset(m, 0xAB, 4 * PG); one("a page and a half from a page's start", m, 4 * PG, PG, PG + PG / 2);
	m = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0); memset(m, 0xAB, 4 * PG); one("of no length", m, 4 * PG, PG, 0);
	m = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0); one("never written", m, 4 * PG, 0, 4 * PG);
	m = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0); memset(m, 0xAB, 4 * PG); mprotect(m, 4 * PG, PROT_READ); one("made read-only", m, 4 * PG, 0, 4 * PG);
	m = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0); memset(m, 0xAB, 4 * PG); munmap(m + PG, PG); { int r = madvise(m, 4 * PG, MADV_ZERO); printf("with a hole in it: %s; the first page then %s\n", r ? strerror(errno) : "0", held(m, PG)); }
	m = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, -1, 0); memset(m, 0xAB, 4 * PG); one("shared memory", m, 4 * PG, 0, 4 * PG);
	{ char path[1024]; const char *dir = getenv("TMPDIR"); snprintf(path, sizeof path, "%s/madvzero.XXXXXX", dir && *dir ? dir : "/tmp"); int f = mkstemp(path); unlink(path); if (f < 0) { printf("no file to map: %s\n", strerror(errno)); return 1; } ftruncate(f, 4 * PG);
	  m = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, f, 0); memset(m, 0xAB, 4 * PG); one("a file mapped privately and written", m, 4 * PG, 0, 4 * PG);
	  m = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0); memset(m, 0xAB, 4 * PG); one("a file mapped shared", m, 4 * PG, 0, 4 * PG); }
	m = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0); memset(m, 0xAB, 4 * PG);
	{ pid_t c = fork(); if (!c) { one("in a child, of memory it has from its parent", m, 4 * PG, 0, 4 * PG); _exit(0); } int st; waitpid(c, &st, 0); one("in the parent after it", m, 4 * PG, 0, 4 * PG); }
	one("an address that is nothing", (void *)0x7000000000, 0, 0, PG);
	return 0;
}
