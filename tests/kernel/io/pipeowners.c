// XNU sys_pipe.c pipeselwakeup calls proc_signal for a PID and gsignal
// for a negative group ID. Both targets here are disposable children.
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t count, sender, uid, code, status;

static void caught(int sig, siginfo_t *info, void *context) {
	count++;
	sender = info->si_pid;
	uid = info->si_uid;
	code = info->si_code;
	status = info->si_status;
}

struct child {
	pid_t pid;
	int ask, answer;
};

// A control pipe orders each observation after the parent's data write.
// Neither child has a descriptor for the pipe triggering SIGIO.
static struct child start(pid_t parent, int previous) {
	int ask[2], answer[2];
	if (pipe(ask) || pipe(answer)) exit(1);
	pid_t pid = fork();
	if (pid < 0) exit(2);
	if (!pid) {
		close(ask[1]);
		close(answer[0]);
		if (previous >= 0) close(previous);
		char c;
		while (read(ask[0], &c, 1) == 1) {
			int result[] = {count, sender == parent, uid == getuid(), code, status};
			count = 0;
			if (write(answer[1], result, sizeof result) != sizeof result) _exit(3);
		}
		_exit(0);
	}
	close(ask[0]);
	close(answer[1]);
	return (struct child){pid, ask[1], answer[0]};
}

static void report(struct child child) {
	int result[5];
	if (write(child.ask, "?", 1) != 1 ||
	    read(child.answer, result, sizeof result) != sizeof result) exit(4);
	printf(" %d", result[0]);
	if (result[0]) printf("(parent %d uid %d code %d status %d)", result[1], result[2], result[3], result[4]);
}

static void finish(struct child child) {
	int result;
	close(child.ask);
	close(child.answer);
	if (waitpid(child.pid, &result, 0) != child.pid || result) exit(5);
}

int main(void) {
	struct sigaction action = {.sa_sigaction = caught, .sa_flags = SA_SIGINFO | SA_RESTART};
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGIO, &action, NULL)) return 6;
	struct child leader = start(getpid(), -1);
	struct child member = start(getpid(), leader.ask);
	if (setpgid(leader.pid, leader.pid) || setpgid(member.pid, leader.pid) ||
	    getpgid(leader.pid) != leader.pid || getpgid(member.pid) != leader.pid) return 7;

	int data[2];
	if (pipe(data) || fcntl(data[0], F_SETFL, O_ASYNC)) return 8;
	int group = -leader.pid;
	const char *labels[] = {"leader", "member", "group", "member left", "cleared"};
	int owners[] = {leader.pid, member.pid, group, group, 0};
	for (int i = 0; i < 5; i++) {
		if (i == 3) {
			if (setpgid(member.pid, member.pid) || getpgid(member.pid) != member.pid) return 9;
		} else if (i == 2) {
			if (ioctl(data[0], FIOSETOWN, &group)) return 10;
		} else if (fcntl(data[0], F_SETOWN, owners[i])) return 11;
		int raw = 0;
		if (ioctl(data[0], TIOCGPGRP, &raw) || raw != owners[i] ||
		    fcntl(data[0], F_GETOWN) != -raw || write(data[1], "x", 1) != 1) return 12;
		printf("%s", labels[i]);
		report(leader);
		report(member);
		printf(" outside %d\n", count);
	}
	close(data[0]);
	close(data[1]);
	finish(member);
	finish(leader);
	return 0;
}
