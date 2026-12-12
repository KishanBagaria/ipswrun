// The oldest member of the group can be the youngest process. The last
// donice result determines setpriority's return even on partial success.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static pid_t child(void) {
	pid_t pid = fork();
	if (pid == 0) {
		for (;;)
			pause();
	}
	return pid;
}

static void reap(pid_t pid) {
	if (pid > 0) {
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
	}
}

int main(void) {
	pid_t older = child(), younger = child();
	int failed = 1;
	if (older <= 0 || younger <= 0 || setpgid(younger, 0) ||
	    setpgid(older, younger) || setpriority(PRIO_PROCESS, younger, 8))
		goto out;
	errno = 0;
	int r = setpriority(PRIO_PGRP, younger, 4);
	printf("set group: %d errno %d\n", r, errno);
	printf("older: %d\n", getpriority(PRIO_PROCESS, older));
	printf("younger: %d\n", getpriority(PRIO_PROCESS, younger));
	failed = 0;
out:
	reap(older);
	reap(younger);
	return failed;
}
