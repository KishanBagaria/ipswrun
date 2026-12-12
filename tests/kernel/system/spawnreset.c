// Compare inherited credentials with RESETIDS, including SETEXEC and fork.
// An emulated root process can set an explicit list before spawning.
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;

static int run(char *exe, char *mode, short flags, int count) {
	posix_spawnattr_t attr;
	posix_spawnattr_init(&attr);
	posix_spawnattr_setflags(&attr, flags);
	char expected[16];
	snprintf(expected, sizeof expected, "%d", count);
	char *args[] = {exe, mode, expected, NULL};
	pid_t pid;
	int r = posix_spawn(&pid, exe, NULL, &attr, args, environ);
	posix_spawnattr_destroy(&attr);
	if (r != 0) return r;
	int status;
	return waitpid(pid, &status, 0) == pid && WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

int main(int argc, char **argv) {
	gid_t groups[64];
	if (argc > 1) {
		int n = getgroups(64, groups);
		if (n != atoi(argv[2]) || n < 1 || groups[0] != getegid()) return 2;
		if (!strcmp(argv[1], "replace"))
			return run(argv[0], "setexec", POSIX_SPAWN_SETEXEC | POSIX_SPAWN_RESETIDS, 1);
		if (strcmp(argv[1], "inherit") && (getuid() != geteuid() || getgid() != getegid())) return 3;
		printf("%s: groups and IDs match\n", argv[1]);
		return 0;
	}
	if (geteuid() == 0) {
		gid_t list[] = {20, 80, 80};
		if (setgroups(3, list) || seteuid(501)) return 4;
	}
	int n = getgroups(64, groups);
	if (n < 2) return 5;
	if (run(argv[0], "inherit", 0, n) || run(argv[0], "reset", POSIX_SPAWN_RESETIDS, 1) ||
	    run(argv[0], "replace", 0, n)) return 6;
	pid_t pid = fork();
	if (pid == 0) {
		gid_t copy[64];
		_exit(getgroups(64, copy) != n || memcmp(copy, groups, n * sizeof(gid_t)));
	}
	int status;
	if (pid < 0 || waitpid(pid, &status, 0) != pid || status || getgroups(0, NULL) != n) return 7;
	printf("fork: groups match\n");
	return 0;
}
