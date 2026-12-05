// The port a process's task may be looked at by (task_inspect_for_pid): its own for the asking,
// under a name of its own, held once more each time; nobody else's for a user; the kernel's
// for nobody; what the task says of itself by it; and what is said of a task that is not the caller's and of a pid no process has.
// It prints the same on a Mac as under ipswrun.
#include <errno.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int task_inspect_for_pid(mach_port_name_t target, int pid, mach_port_name_t *t);
int task_read_for_pid(mach_port_name_t target, int pid, mach_port_name_t *t);

static void ask(const char *what, mach_port_t target, int pid) {
	mach_port_t port = 0x1234;
	errno = 0;
	int r = task_inspect_for_pid(target, pid, &port);
	mach_port_type_t type = 0;
	mach_port_urefs_t held = 0;
	if (!r) {
		mach_port_type(mach_task_self(), port, &type);
		mach_port_get_refs(mach_task_self(), port, MACH_PORT_RIGHT_SEND, &held);
	}
	printf("%s: %s, the name %s, of type %#x, held %u times, its task's own name %d\n", what, r ? strerror(errno) : "done", port == 0x1234 ? "left as it was" : port ? "written" : "written as 0", type, held,
	       port == mach_task_self());
}

int main(void) {
	ask("its own", mach_task_self(), getpid());
	ask("its own again", mach_task_self(), getpid());
	mach_port_t read = 0, inspect = 0;
	task_read_for_pid(mach_task_self(), getpid(), &read);
	task_inspect_for_pid(mach_task_self(), getpid(), &inspect);
	printf("the name it reads its task by is the same %d\n", read == inspect);
	// What the task says of itself by that port (task_info): as by its own, but for where its
	// libraries are and one more.
	static const int flavors[] = {0, 3, 8, 9, 10, 14, 15, 17, 18, 20, 22, 24};
	for (unsigned i = 0; i < sizeof flavors / sizeof *flavors; i++) {
		int flavor = flavors[i];
		integer_t by[1024], own[1024];
		mach_msg_type_number_t n = 1024, m = 1024;
		kern_return_t a = task_info(inspect, flavor, by, &n), b = task_info(mach_task_self(), flavor, own, &m);
		if (a != b || (!a && n != m))
			printf("task_info %d by that port: %d, and by its own: %d\n", flavor, a, b);
	}
	ask("launchd's", mach_task_self(), 1);
	ask("the kernel's", mach_task_self(), 0);
	ask("of no process", mach_task_self(), 99999);
	ask("its own, by a task that is none", 0x777777, getpid());
	ask("of no process, by a task that is none", 0x777777, 99999);
	ask("the kernel's, by a task that is none", 0x777777, 0);
	fflush(stdout);
	pid_t child = fork();
	if (!child) {
		pause();
		_exit(0);
	}
	ask("a child's", mach_task_self(), child);
	errno = 0;
	int r = task_inspect_for_pid(mach_task_self(), getpid(), (mach_port_name_t *)8);
	printf("its own, with nowhere to write the name: %s\n", r ? strerror(errno) : "done");
	kill(child, SIGKILL);
	waitpid(child, NULL, 0);
	return 0;
}
