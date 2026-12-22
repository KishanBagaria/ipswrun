// A process that never waits, and gives memory back to the kernel or sends to a full queue
// every time round, does not keep another from waking at its time: its parent, or a child of
// it, wakes from a sleep. It says what happened and never how long it took. It prints the same
// natively on a Mac as under ipswrun.
#include <mach/mach.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *ending(pid_t child) {
	static char text[48];
	int status;
	waitpid(child, &status, 0);
	if (WIFSIGNALED(status))
		snprintf(text, sizeof text, "ended by signal %d", WTERMSIG(status));
	else
		snprintf(text, sizeof text, "ended with %d", WEXITSTATUS(status));
	return text;
}

// spin goes round for good the way it is told: 0 maps and unmaps a page, 1 allocates and
// deallocates one by Mach, 2 sends to a queue that is full and is told at once it timed out.
static void spin(int how) {
	mach_port_t port = MACH_PORT_NULL, task = mach_task_self();
	if (how == 2) {
		mach_port_limits_t limits = {.mpl_qlimit = 0};
		if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &port) ||
		    mach_port_insert_right(task, port, port, MACH_MSG_TYPE_MAKE_SEND) ||
		    mach_port_set_attributes(task, port, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&limits,
		                             MACH_PORT_LIMITS_INFO_COUNT))
			_exit(2);
	}
	for (;;) {
		if (how == 0) {
			void *page = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
			if (page == MAP_FAILED || munmap(page, 16384))
				_exit(3);
		} else if (how == 1) {
			vm_address_t at = 0;
			if (vm_allocate(task, &at, 16384, VM_FLAGS_ANYWHERE) || vm_deallocate(task, at, 16384))
				_exit(4);
		} else {
			mach_msg_header_t h = {.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0),
			                       .msgh_size = sizeof h, .msgh_remote_port = port, .msgh_id = 1};
			if (mach_msg(&h, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof h, 0, MACH_PORT_NULL, 0,
			             MACH_PORT_NULL) != MACH_SEND_TIMED_OUT)
				_exit(5);
			void *page = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
			if (page == MAP_FAILED || munmap(page, 16384))
				_exit(3);
		}
	}
}

static const char *const ways[] = {
	"maps and unmaps a page",
	"allocates and deallocates a page by Mach",
	"sends to a full queue with no time to wait, and unmaps a page",
};

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	for (int how = 0; how < 3; how++) {
		pid_t child = fork();
		if (!child)
			spin(how);
		usleep(300000);
		kill(child, SIGTERM);
		printf("a copy that %s every time round, sent SIGTERM by its parent after a sleep: %s\n", ways[how], ending(child));
	}
	// And the other way round: a child that sleeps, beside its parent that goes round.
	pid_t child = fork();
	if (!child) {
		usleep(300000);
		_exit(7);
	}
	int status = 0;
	pid_t got;
	mach_port_t task = mach_task_self();
	while ((got = waitpid(child, &status, WNOHANG)) == 0) {
		vm_address_t at = 0;
		if (vm_allocate(task, &at, 16384, VM_FLAGS_ANYWHERE) || vm_deallocate(task, at, 16384))
			return 4;
	}
	printf("a child that sleeps, beside its parent that deallocates a page every time round: %s %d\n",
	       got == child && WIFEXITED(status) ? "exited with" : "did not exit", WEXITSTATUS(status));
	return 0;
}
