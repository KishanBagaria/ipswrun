// Memory that may be written and not read (PROT_WRITE alone): of no file, and of a file, shared
// and private. An arm64 page table has no such page, so it is read as well. It prints the same
// natively on a Mac as under ipswrun.
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

static sigjmp_buf back;
static volatile int caught;

static void fault(int sig) {
	caught = sig;
	siglongjmp(back, 1);
}

// touch reads, writes or adds to *at, and says what it found or what signal it took.
static void touch(const char *what, volatile unsigned *at, int how) {
	caught = 0;
	if (sigsetjmp(back, 1)) {
		printf("%s: signal %d\n", what, caught);
		return;
	}
	unsigned v = 0;
	if (how == 0)
		v = *at;
	else if (how == 1)
		*at = 7;
	else
		v = atomic_fetch_add((_Atomic unsigned *)at, 1);
	printf("%s: %#x\n", what, v);
}

int main(void) {
	signal(SIGBUS, fault);
	signal(SIGSEGV, fault);
	volatile unsigned *anon = mmap(NULL, 16384, PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	touch("of no file, read", anon, 0);
	touch("written", anon, 1);
	touch("read", anon, 0);
	touch("added to", anon, 2);

	char path[1024];
	const char *dir = getenv("TMPDIR");
	snprintf(path, sizeof path, "%s/writeonly.XXXXXX", dir && *dir ? dir : "/tmp");
	int fd = mkstemp(path);
	write(fd, "0123456789abcdef", 16);
	for (int shared = 1; shared >= 0; shared--) {
		volatile unsigned *file = mmap(NULL, 16384, PROT_WRITE, shared ? MAP_SHARED : MAP_PRIVATE, fd, 0);
		printf("%s:\n", shared ? "of a file, shared" : "of a file, private");
		touch("  read", file + 1, 0);
		touch("  added to", file + 1, 2);
		touch("  written", file + 2, 1);
		touch("  read", file + 2, 0);
		munmap((void *)file, 16384);
		file = mmap(NULL, 16384, PROT_WRITE, shared ? MAP_SHARED : MAP_PRIVATE, fd, 0);
		touch("  mapped again and added to", file + 3, 2);
		munmap((void *)file, 16384);
	}
	close(fd);
	unlink(path);
	return 0;
}
