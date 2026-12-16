// Another process ended with a reason (terminate_with_payload), as RunningBoard ends a process
// whose owner has gone: what the call returns and how the process ended, of a copy of this one of
// the same user that waits; of a process that is gone, of none, and of a copy that ends itself so.
// It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern int terminate_with_payload(int pid, uint32_t reason_namespace, uint64_t reason_code, void *payload, uint32_t payload_size,
                                  const char *reason_string, uint64_t reason_flags);

#define NAMESPACE 5 // OS_REASON_TEST

static const char *ended(int status) {
	static char said[64];
	if (WIFSIGNALED(status)) {
		snprintf(said, sizeof said, "by signal %d", WTERMSIG(status));
	} else if (WIFEXITED(status)) {
		snprintf(said, sizeof said, "with status %d", WEXITSTATUS(status));
	} else {
		snprintf(said, sizeof said, "otherwise");
	}
	return said;
}

static void say(const char *what, int r) {
	printf("%s: %d%s%s", what, r, r < 0 ? " " : "", r < 0 ? strerror(errno) : "");
}

int main(void) {
	int go[2];
	pipe(go);
	pid_t other = fork();
	if (other == 0) {
		char byte;
		close(go[1]);
		read(go[0], &byte, 1);
		_exit(0);
	}
	close(go[0]);
	errno = 0;
	say("another", terminate_with_payload(other, NAMESPACE, 7, NULL, 0, "for a test", 0));
	int status = 0;
	waitpid(other, &status, 0);
	printf("; it ended %s\n", ended(status));
	close(go[1]);

	errno = 0;
	say("one that is gone", terminate_with_payload(other, NAMESPACE, 7, NULL, 0, "for a test", 0));
	printf("\n");
	errno = 0;
	say("process 0", terminate_with_payload(0, NAMESPACE, 7, NULL, 0, "for a test", 0));
	printf("\n");

	pid_t self = fork();
	if (self == 0) {
		int r = terminate_with_payload(getpid(), NAMESPACE, 7, NULL, 0, "for a test", 0);
		_exit(r == 0 ? 20 : 30 + errno);
	}
	waitpid(self, &status, 0);
	printf("one that ends itself: it ended %s\n", ended(status));
	return 0;
}
