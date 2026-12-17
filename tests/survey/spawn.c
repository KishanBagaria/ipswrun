// spawn <path> [arguments]: the survey's parent of each binary, as native.pl is on a Mac, so
// that the program's parent is not launchd. It starts the program and exits as it ended, a
// signal as a shell says it (128 + N). Built by ipswrun for the release, iOS's included, which
// has no perl.
#include <errno.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	pid_t c = fork();
	if (c < 0) return perror("fork"), 126;
	if (c == 0) {
		execv(argv[1], argv + 1);
		_exit(127);
	}
	int st;
	while (waitpid(c, &st, 0) < 0)
		if (errno != EINTR) return perror("waitpid"), 126;
	return WIFSIGNALED(st) ? 128 + WTERMSIG(st) : WEXITSTATUS(st);
}
