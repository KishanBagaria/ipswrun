// PROC_PIDLISTFDS with no buffer reports table capacity plus 20 entries.
// A copied table can be smaller than its parent's even while the highest
// descriptor is still open.
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

extern int proc_pidinfo(int, int, uint64_t, void *, int);
extern char **environ;

static int capacity(void) {
	return proc_pidinfo(getpid(), 1, 0, NULL, 0) / 8 - 20;
}

static int joined(pid_t pid) {
	int status;
	return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status);
}

int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc > 1) {
		printf("%s room %d open %d\n", argv[1], capacity(), fcntl(128, F_GETFD) >= 0);
		return 0;
	}
	char path[1024];
	uint32_t len = sizeof path;
	if (_NSGetExecutablePath(path, &len)) return 1;
	int fd = open("/dev/null", O_RDONLY);
	if (fd < 0) return 1;
	int numbers[] = {24, 25, 49, 50, 99, 100, 149, 150, 199, 200};
	pid_t pid;
	for (int i = 0; i < sizeof numbers / sizeof *numbers; i++) {
		int high = numbers[i];
		if (dup2(fd, high) != high) return 2;
		pid = fork();
		if (!pid) {
			int before = capacity();
			if (close(high)) _exit(3);
			int after = capacity();
			if (dup2(fd, before) != before) _exit(4);
			printf("fork %d room %d after close %d expanded %d\n", high, before, after, capacity());
			_exit(0);
		}
		if (!joined(pid) || close(high)) return 3;
	}
	if (dup2(fd, 128) != 128) return 4;
	printf("parent room %d\n", capacity());
	char *args[] = {path, "spawn", NULL};
	if (posix_spawn(&pid, path, NULL, NULL, args, environ) || !joined(pid)) return 5;
	if (fcntl(128, F_SETFD, FD_CLOEXEC)) return 6;
	args[1] = "spawn cloexec";
	if (posix_spawn(&pid, path, NULL, NULL, args, environ) || !joined(pid)) return 7;
	if (close(128)) return 8;
	posix_spawn_file_actions_t acts;
	if (posix_spawn_file_actions_init(&acts) || posix_spawn_file_actions_adddup2(&acts, fd, 128)) return 9;
	args[1] = "spawn dup2";
	if (posix_spawn(&pid, path, &acts, NULL, args, environ) || !joined(pid)) return 10;
	posix_spawn_file_actions_destroy(&acts);
	if (dup2(fd, 128) != 128 || fcntl(128, F_SETFD, FD_CLOEXEC)) return 11;
	args[1] = "exec cloexec";
	execve(path, args, environ);
	return 12;
}
