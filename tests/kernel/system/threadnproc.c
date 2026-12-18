// The process limit (RLIMIT_NPROC) of a thread of root's that has taken another user's place
// (settid): what is counted is the processes of that user, which root's own process that the
// thread is of is not, so the first process the thread starts under a limit of one is let be
// and the second, while the first is there, is refused (EAGAIN), by fork and by posix_spawn;
// once the first is gone another may be started; and the process back as root's own is not
// held to the limit. Run as root.
#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define NONE (~0u - 100)
#define USER 7777
extern char **environ;

// started forks a child that waits on a pipe of its own until it is told to go, says what fork
// said, and gives the pipe's end that tells it to go in *go (-1 where there is no child).
static pid_t started(const char *how, int *go) {
	int hold[2];
	*go = -1;
	if (pipe(hold)) return -1;
	pid_t pid = fork();
	if (pid == 0) {
		char c;
		read(hold[0], &c, 1);
		_exit(getuid() == USER ? 0 : 1);
	}
	int was = errno;
	close(hold[0]);
	if (pid > 0) *go = hold[1];
	else close(hold[1]);
	printf("%s: %s\n", how, pid > 0 ? "a child" : strerror(was));
	fflush(stdout);
	return pid;
}

static void ended(pid_t pid, int go) {
	int status = 0;
	if (pid <= 0) return;
	write(go, "x", 1);
	close(go);
	waitpid(pid, &status, 0);
	printf("  it ended %d, the user's %d\n", WIFEXITED(status), WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(void) {
	struct rlimit was, one;
	if (getrlimit(RLIMIT_NPROC, &was)) return 1;
	one = was;
	one.rlim_cur = 1;
	if (setrlimit(RLIMIT_NPROC, &one)) return 2;
	int go1, go2, go3, goa, gob;
	errno = 0;
	int r = syscall(SYS_settid, USER, USER);
	printf("taking (%d, %d): %d errno %d\n", USER, USER, r, errno);
	pid_t first = started("first fork", &go1);
	pid_t second = started("second fork, the first there", &go2);
	char *args[] = {"/usr/bin/true", 0};
	pid_t spawned = 0;
	r = posix_spawn(&spawned, args[0], 0, 0, args, environ);
	printf("posix_spawn, the first there: %s\n", r ? strerror(r) : "a child");
	if (r == 0) waitpid(spawned, 0, 0);
	ended(first, go1);
	ended(second, go2);
	pid_t third = started("fork, the first gone", &go3);
	ended(third, go3);
	errno = 0;
	r = syscall(SYS_settid, NONE, NONE);
	printf("back to its own: %d errno %d\n", r, errno);
	pid_t a = started("root's fork", &goa), b = started("root's second fork", &gob);
	ended(a, goa);
	ended(b, gob);
	return setrlimit(RLIMIT_NPROC, &was) != 0;
}
