// task_read_for_pid and task_inspect_for_pid by root with neither entitlement: a port to a
// process of its own program (a child), and none (EPERM) to launchd or to one of the system's
// (/bin/sleep), as measured on macOS 27.3 with protection on; and the kernel's none (EPERM)
// before the task asking is looked at. Run as root.
#include <errno.h>
#include <mach/mach.h>
#include <spawn.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

extern kern_return_t task_read_for_pid(mach_port_t, int, mach_port_t *);
extern kern_return_t task_inspect_for_pid(mach_port_t, int, mach_port_t *);
extern char **environ;

static void one(const char *what, int pid) {
	mach_port_t read = 0, inspect = 0;
	kern_return_t kr = task_read_for_pid(mach_task_self(), pid, &read);
	int er = kr ? errno : 0;
	kern_return_t ki = task_inspect_for_pid(mach_task_self(), pid, &inspect);
	int ei = ki ? errno : 0;
	int threads = -1;
	if (kr == KERN_SUCCESS) {
		thread_act_array_t list;
		mach_msg_type_number_t n;
		if (task_threads(read, &list, &n) == KERN_SUCCESS) threads = (int)n;
	}
	printf("%s: read %d errno %d port %d threads %d; inspect %d errno %d port %d\n", what, kr, er, read != 0, threads, ki,
	       ei, inspect != 0);
}

int main(void) {
	if (getuid() != 0) return 2;
	pid_t child = fork();
	if (child == 0) {
		pause();
		_exit(0);
	}
	pid_t sleeper;
	char *argv[] = {"sleep", "30", NULL};
	if (posix_spawn(&sleeper, "/bin/sleep", NULL, NULL, argv, environ) != 0) return 3;
	one("self", getpid());
	one("child", child);
	one("launchd", 1);
	one("system", sleeper);
	mach_port_t none = 77;
	kern_return_t k = task_read_for_pid(MACH_PORT_NULL, 0, &none);
	printf("kernel by no task: read %d errno %d port %d\n", k, k ? errno : 0, none != 0);
	kill(child, SIGKILL);
	kill(sleeper, SIGKILL);
	while (wait(NULL) > 0) {
	}
	return 0;
}
