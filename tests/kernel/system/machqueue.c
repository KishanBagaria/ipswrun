// Guest only. A queued message should outlive the first process.
#include <mach/mach.h>
#include <signal.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

extern kern_return_t bootstrap_look_up(mach_port_t, const char *, mach_port_t *);
extern int proc_listpids(uint32_t, uint32_t, void *, int);
extern int proc_name(int, void *, uint32_t);

static pid_t findjob(void) {
	pid_t pids[1024];
	int bytes = proc_listpids(1, 0, pids, sizeof pids);
	if (bytes <= 0 || bytes >= (int)sizeof pids) return -1;
	for (int i = 0; i < bytes / (int)sizeof *pids; i++) {
		char name[64] = "";
		if (pids[i] <= 1 || pids[i] == getpid()) continue;
		if (proc_name(pids[i], name, sizeof name) > 0 && !strcmp(name, "ReportMemoryException")) return pids[i];
	}
	return 0;
}

// Yield to the launch, then stop the job before it dequeues the message.
static pid_t await_job(void) {
	for (int i = 0; i < 1500; i++) {
		usleep(1000);
		pid_t pid = findjob();
		if (pid) return pid;
	}
	return 0;
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only")) return 1;
	if (findjob() != 0) return 2;
	mach_port_t dest;
	if (bootstrap_look_up(bootstrap_port, "com.apple.ReportMemoryException", &dest)) return 3;
	mach_msg_header_t msg = {
		.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0),
		.msgh_remote_port = dest, .msgh_size = sizeof msg,
	};
	if (mach_msg_send(&msg)) return 4;
	pid_t first = await_job();
	if (first <= 1 || kill(first, SIGKILL)) return 5;
	usleep(10000);
	mach_port_type_t kind = 0;
	if (mach_port_type(mach_task_self(), dest, &kind) || !(kind & MACH_PORT_TYPE_SEND)) return 6;
	if (sleep(9) || findjob() != 0) return 7;
	pid_t second = await_job();
	if (second <= 1 || second == first || kill(second, SIGKILL)) return 8;
	puts("send right survived, queued message started another process");
	return 0;
}
