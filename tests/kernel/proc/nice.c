// Only change priorities in a fresh group of our own children.
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static pid_t member(pid_t group) {
	pid_t pid = fork();
	if (pid == 0) {
		for (;;)
			pause();
	}
	if (pid < 0 || setpgid(pid, group) != 0) {
		perror("make group");
		exit(1);
	}
	return pid;
}

static void get(const char *label, int which, id_t who) {
	errno = 0;
	int value = getpriority(which, who);
	printf("%s: %d errno %d\n", label, value, errno);
}

static void set(const char *label, int which, id_t who, int value) {
	errno = 0;
	int r = setpriority(which, who, value);
	printf("%s to %d: %d errno %d\n", label, value, r, errno);
}

int main(void) {
	pid_t first = member(0), second = member(first);
	get("negative pid", PRIO_PROCESS, -1);
	set("negative pid", PRIO_PROCESS, -1, 5);
	get("missing", PRIO_PROCESS, INT_MAX);
	get("launchd", PRIO_PROCESS, 1);
	set("first", PRIO_PROCESS, first, 8);
	get("first", PRIO_PROCESS, first);
	get("parent", PRIO_PROCESS, 0);
	get("group", PRIO_PGRP, first);
	set("group", PRIO_PGRP, first, 4);
	get("first", PRIO_PROCESS, first);
	get("second", PRIO_PROCESS, second);
	get("group", PRIO_PGRP, first);
	set("group", PRIO_PGRP, first, 12);
	set("second", PRIO_PROCESS, second, 99);
	get("second", PRIO_PROCESS, second);
	set("group", PRIO_PGRP, first, 15);
	get("first", PRIO_PROCESS, first);
	get("second", PRIO_PROCESS, second);
	get("group", PRIO_PGRP, first);
	kill(first, SIGKILL);
	siginfo_t info;
	waitid(P_PID, first, &info, WEXITED | WNOWAIT);
	get("zombie", PRIO_PROCESS, first);
	set("zombie", PRIO_PROCESS, first, 20);
	get("group before reap", PRIO_PGRP, first);
	waitpid(first, NULL, 0);
	get("group without leader", PRIO_PGRP, first);
	kill(second, SIGKILL);
	waitpid(second, NULL, 0);
	get("empty group", PRIO_PGRP, first);
	set("empty group", PRIO_PGRP, first, 20);
	return 0;
}
