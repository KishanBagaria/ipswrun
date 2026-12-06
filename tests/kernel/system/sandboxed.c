// Whether a process is in a sandbox (sandbox_check of it with no operation, which a daemon
// asks of itself once it has put its profile on, and ends if it is told no): before it puts a
// profile on and after, of a copy of it, and of another process by its number.
//
//   ipswrun latest tests/kernel/system/sandboxed.c
#include <errno.h>
#include <sandbox.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

int sandbox_check(pid_t pid, const char *operation, int type, ...);

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static void asked(const char *what, pid_t pid) {
	errno = 0;
	int r = sandbox_check(pid, NULL, 0);
	printf("%s: %d errno %d\n", what, r, r < 0 ? errno : 0);
}

int main(void) {
	asked("before any profile, of itself", getpid());
	asked("of the first process", 1);
	int held[2], ready[2];
	pipe(held);
	pipe(ready);
	fflush(stdout);
	pid_t child = fork();
	if (child == 0) {
		char *error = NULL, c;
		close(held[1]);
		int r = sandbox_init("(version 1)(allow default)", 0, &error);
		printf("a copy puts a profile on: %d\n", r);
		asked("the copy, of itself", getpid());
		asked("the copy, of the one it is a copy of", getppid());
		fflush(stdout);
		pid_t grandchild = fork();
		if (grandchild == 0) {
			asked("a copy of the copy, of itself", getpid());
			fflush(stdout);
			_exit(0);
		}
		waitpid(grandchild, NULL, 0);
		write(ready[1], "x", 1);
		read(held[0], &c, 1);
		_exit(0);
	}
	char c;
	read(ready[0], &c, 1);
	asked("of the copy that put a profile on, by its number", child);
	asked("of itself still", getpid());
	close(held[1]);
	waitpid(child, NULL, 0);
	char *error = NULL;
	int r = sandbox_init("(version 1)(allow default)", 0, &error);
	printf("it puts a profile on: %d\n", r);
	asked("of itself then", getpid());
	asked("of the first process then", 1);
	return 0;
}
