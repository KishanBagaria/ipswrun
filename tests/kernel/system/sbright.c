// What the sandbox says of a right by its name (SANDBOX_FILTER_RIGHT_NAME), as authd asks it of
// the process that wants a right (authorization-right-obtain), where no process is confined.
#include <errno.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

#define SANDBOX_FILTER_RIGHT_NAME 5 // as authd gives it; the library has no name for it
extern const int SANDBOX_CHECK_NO_REPORT;
int sandbox_check(pid_t pid, const char *operation, int type, ...);

static void ask(const char *what, pid_t pid, const char *operation, int type, const char *right) {
	errno = 0;
	int r = sandbox_check(pid, operation, type, right);
	printf("%s: %d errno %d\n", what, r, r ? errno : 0);
}

int main(void) {
	int named = SANDBOX_FILTER_RIGHT_NAME, quiet = SANDBOX_FILTER_RIGHT_NAME | SANDBOX_CHECK_NO_REPORT;
	pid_t me = getpid();
	ask("a right obtained", me, "authorization-right-obtain", named, "system.preferences");
	ask("and not reported", me, "authorization-right-obtain", quiet, "system.preferences");
	ask("a right there is not", me, "authorization-right-obtain", quiet, "no.such.right");
	ask("an empty name", me, "authorization-right-obtain", quiet, "");
	ask("no name", me, "authorization-right-obtain", quiet, NULL);
	ask("no operation", me, NULL, quiet, "system.preferences");
	ask("no operation and no name", me, NULL, quiet, NULL);
	ask("an operation there is not", me, "no-such-operation", quiet, "system.preferences");
	ask("another operation", me, "file-read-data", quiet, "system.preferences");
	ask("of launchd", 1, "authorization-right-obtain", quiet, "system.preferences");
	ask("of no process", 99999, "authorization-right-obtain", quiet, "system.preferences");
	ask("of no process, an operation there is not", 99999, "no-such-operation", quiet, "system.preferences");
	ask("of no process, nothing asked", 99999, NULL, 0, NULL);
	pid_t ended = fork();
	if (ended == 0) {
		_exit(0);
	}
	waitpid(ended, NULL, 0);
	ask("of a process that has ended", ended, "authorization-right-obtain", quiet, "system.preferences");
	ask("of process -1", -1, "authorization-right-obtain", quiet, "system.preferences");
	ask("of process 0", 0, "authorization-right-obtain", quiet, "system.preferences");
	return 0;
}
