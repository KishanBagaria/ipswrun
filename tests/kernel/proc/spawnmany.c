// Many processes started one after another, each ended and waited for before the next: more than
// the 255 address spaces (ASIDs) a machine of several vCPUs has at once, so that a process ended
// must give its own back. Then one that has ended and is not yet waited for: what is still told of
// it (proc_pid_rusage of the zombie, and wait4's rusage once it is waited for) says it had memory.
// Each start is of this program, which ends with a status of its own. It prints the same natively
// on a Mac as under ipswrun.
#include <mach-o/dyld.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>

extern char **environ;
extern int proc_pid_rusage(int pid, int flavor, rusage_info_t *buffer); // of libproc.h, which iOS has no header of

#define STARTS 300

int main(int argc, char **argv) {
	if (argc > 1 && strcmp(argv[1], "child") == 0) {
		return 7;
	}
	char self[1024];
	uint32_t size = sizeof self;
	_NSGetExecutablePath(self, &size);
	char *args[] = {self, "child", NULL};
	int started = 0, ended = 0;
	for (int i = 0; i < STARTS; i++) {
		pid_t pid = 0;
		if (posix_spawn(&pid, self, NULL, NULL, args, environ) != 0) {
			break;
		}
		started++;
		int status = 0;
		if (waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 7) {
			ended++;
		}
	}
	printf("%d of %d started, %d ended with the status they gave\n", started, STARTS, ended);

	pid_t pid = 0;
	if (posix_spawn(&pid, self, NULL, NULL, args, environ) != 0) {
		return 1;
	}
	siginfo_t info;
	int r = waitid(P_PID, pid, &info, WEXITED | WNOWAIT);
	struct rusage_info_v0 ri = {0};
	int asked = proc_pid_rusage(pid, RUSAGE_INFO_V0, (rusage_info_t *)&ri);
	printf("one ended and not waited for (%d): proc_pid_rusage %d, a resident size: %d\n", r, asked, ri.ri_resident_size > 0);
	int status = 0;
	struct rusage ru = {0};
	r = wait4(pid, &status, 0, &ru) == pid;
	printf("waited for: %d, the most it had resident: %d\n", r, ru.ru_maxrss > 0);
	return 0;
}
