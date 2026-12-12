// Which events survive a failed copyout in waitid and wait4?
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static void report(const char *label, int r) {
	if (r < 0)
		printf("%s: errno %d\n", label, errno);
	else
		printf("%s: %s\n", label, r ? "child" : "zero");
}

int main(void) {
	report("no child", waitid(P_ALL, 0, NULL, WEXITED));
	report("minimum pid", wait4(INT_MIN, NULL, WNOHANG, NULL));
	pid_t pid = fork();
	if (pid < 0)
		return 1;
	if (!pid) {
		for (;;)
			pause();
	}

	report("no event", waitid(P_PID, pid, NULL, WEXITED | WNOHANG));
	unsigned rejected = 0;
	for (unsigned bit = 1; bit; bit <<= 1)
		if (wait4(pid, NULL, WNOHANG | bit, NULL) != 0)
			rejected |= bit;
	printf("unexpected wait4 bits: %#x\n", rejected);

	int *bad = (int *)1;
	kill(pid, SIGSTOP);
	report("waitid stop", waitid(P_PID, pid, NULL, WSTOPPED));
	report("wait4 stop", wait4(pid, bad, WUNTRACED | WNOHANG, NULL));
	report("retry stop", wait4(pid, NULL, WUNTRACED | WNOHANG, NULL));
	kill(pid, SIGCONT);
	report("waitid continue", waitid(P_PID, pid, NULL, WCONTINUED));
	report("wait4 continue", wait4(pid, bad, WCONTINUED | WNOHANG, NULL));
	report("retry continue", wait4(pid, NULL, WCONTINUED | WNOHANG, NULL));

	kill(pid, SIGTERM);
	report("waitid exit", waitid(P_PID, pid, NULL, WEXITED));
	report("wait4 status", wait4(pid, bad, 0, NULL));
	int status = 0;
	report("wait4 usage", wait4(pid, &status, 0, (struct rusage *)1));
	printf("status before usage fault: %d\n", status);
	report("reap with all bits", wait4(pid, NULL, -1, NULL));
	report("already reaped", wait4(pid, NULL, 0, NULL));
	return 0;
}
