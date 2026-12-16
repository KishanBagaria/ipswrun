// What a program started with _POSIX_SPAWN_NANO_ALLOCATOR is told of the allocator to use, which
// xpcproxy asks for the jobs it becomes: among the kernel's own strings after the environment
// (apple[]), the one for it, and without the flag none; and where it is among them, after the
// program's path and the one the libraries erase before main (where the commpage's code is), and
// before the two others they erase (the stack guard and the malloc entropy). Each start is of this
// program, which says what it was told, by itself and as the program a copy becomes with
// POSIX_SPAWN_SETEXEC. It prints the same natively on a Mac as under ipswrun.
#include <mach-o/dyld.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

#define NANO_ALLOCATOR 0x0200 // _POSIX_SPAWN_NANO_ALLOCATOR, of spawn_private.h

static void start(const char *what, short flags, int exec) {
	char self[1024];
	uint32_t size = sizeof self;
	_NSGetExecutablePath(self, &size);
	char *argv[] = {self, "tell", NULL};
	posix_spawnattr_t attr;
	posix_spawnattr_init(&attr);
	posix_spawnattr_setflags(&attr, exec ? flags | POSIX_SPAWN_SETEXEC : flags);
	printf("%s: ", what);
	fflush(stdout);
	pid_t pid = 0;
	int error = 0;
	if (exec) {
		if ((pid = fork()) == 0) {
			posix_spawn(NULL, self, NULL, &attr, argv, environ);
			_exit(1);
		}
	} else {
		error = posix_spawn(&pid, self, NULL, &attr, argv, environ);
	}
	posix_spawnattr_destroy(&attr);
	if (error) {
		printf("%s\n", strerror(error));
		return;
	}
	waitpid(pid, NULL, 0);
}

// How many of the strings from `s` on are empty, one after another.
static int count(char **s) {
	int n = 0;
	while (s[n] && s[n][0] == 0) {
		n++;
	}
	return n;
}

int main(int argc, char **argv, char **envp, char **apple) {
	if (argc > 1 && strcmp(argv[1], "tell") == 0) {
		int told = 0, at = 0, empty = count(apple + 1);
		for (char **s = apple; *s; s++) {
			if (strncmp(*s, "MallocNanoZone", 14) == 0) {
				printf("%s%s", told++ ? ", " : "", *s);
				at = (int)(s - apple);
			}
		}
		printf("%s", told ? "" : "nothing of it");
		if (told) {
			printf(" at %d, after %d erased; then %d erased, and then %.10s", at, empty, count(apple + at + 1), apple[at + 1 + count(apple + at + 1)]);
		} else {
			printf("; %d erased after the path, and then %.10s", empty, apple[1 + empty]);
		}
		printf("\n");
		return 0;
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	start("started with the flag", NANO_ALLOCATOR, 0);
	start("started without", 0, 0);
	start("become with the flag", NANO_ALLOCATOR, 1);
	start("become without", 0, 1);
	return 0;
}
