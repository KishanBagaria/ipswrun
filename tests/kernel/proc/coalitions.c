// The coalitions a process is in, as proc_pidinfo's flavour 20 says them: two numbers, one of
// each kind, and three words of nothing. The kernel and launchd are in the first of each kind,
// 1 and 3; a copy of a process is in its parent's; anything else is in a pair launchd made for
// what it started, whose numbers are whichever the kernel had come to. It prints the same on
// a Mac as under ipswrun.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int proc_pidinfo(int pid, int flavor, uint64_t arg, void *buffer, int buffersize);

static int ask(const char *what, int pid, void *buffer, int size) {
	errno = 0;
	int r = proc_pidinfo(pid, 20, 0, buffer, size);
	printf("%s, into %d bytes: %d%s%s\n", what, size, r, r > 0 ? "" : ", ", r > 0 ? "" : strerror(errno));
	return r;
}

int main(void) {
	uint64_t own[6], other[6];
	memset(own, 0xee, sizeof own);
	ask("its own", getpid(), own, 40);
	printf("  its numbers are past the kernel's four %d, apart by one %d, then %llx %llx %llx, and the next word is left %d\n", own[0] > 4 && own[1] > 4, own[1] == own[0] + 1,
	       own[2], own[3], own[4], own[5] == 0xeeeeeeeeeeeeeeee);
	memset(other, 0, sizeof other);
	ask("launchd's", 1, other, 40);
	printf("  %llu %llu\n", other[0], other[1]);
	memset(other, 0, sizeof other);
	ask("the kernel's", 0, other, 40);
	printf("  %llu %llu\n", other[0], other[1]);
	ask("its own, a byte short", getpid(), other, 39);
	ask("its own, with room to spare", getpid(), other, 64);
	ask("of no process", 99999, other, 40);
	ask("its own, to nowhere", getpid(), (void *)8, 40);
	fflush(stdout);
	pid_t child = fork();
	if (!child) {
		memset(other, 0, sizeof other);
		proc_pidinfo(getpid(), 20, 0, other, 40);
		printf("a copy of it is in the same %d\n", other[0] == own[0] && other[1] == own[1]);
		fflush(stdout);
		_exit(0);
	}
	waitpid(child, NULL, 0);
	return 0;
}
