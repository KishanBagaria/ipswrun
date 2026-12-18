// bootstrap_register by a program launchd did not start, of a name no job has: with a port, the
// name is the program's while the port lives, found by it and by a child, and refused to the child;
// with no port at all, it is taken and held for good, and a lookup finds it with no port. The
// names carry the pid, since a name registered with no port stays on a Mac until it restarts.
// It prints the same natively on a Mac (over ssh) as under ipswrun.
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static void look(const char *who, const char *name) {
	mach_port_t port = MACH_PORT_NULL;
	kern_return_t kr = bootstrap_look_up(bootstrap_port, name, &port);
	printf("%s: lookup %d, %s\n", who, kr, port ? "a port" : "no port");
}

static void checkin(const char *who, const char *name) {
	mach_port_t port = MACH_PORT_NULL;
	kern_return_t kr = bootstrap_check_in(bootstrap_port, name, &port);
	printf("%s: check-in %d, %s\n", who, kr, port ? "a port" : "no port");
}

static mach_port_t receive(void) {
	mach_port_t port = MACH_PORT_NULL;
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
	mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
	return port;
}

// child looks the name up, checks it in and registers it, in a process of its own.
static void child(const char *name) {
	fflush(stdout);
	pid_t pid = fork();
	if (pid == 0) {
		look("  a child", name);
		checkin("  a child", name);
		printf("  a child: register %d\n", bootstrap_register(bootstrap_port, (char *)name, receive()));
		fflush(stdout);
		_exit(0);
	}
	waitpid(pid, NULL, 0);
}

int main(void) {
	char name[128];
	snprintf(name, sizeof name, "com.example.ipswrun.register.%d", getpid());
	mach_port_t port = receive();
	printf("with a port: register %d\n", bootstrap_register(bootstrap_port, name, port));
	printf("  again %d\n", bootstrap_register(bootstrap_port, name, port));
	look("  itself", name);
	checkin("  itself", name);
	child(name);
	mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
	look("  once its port is gone", name);

	snprintf(name, sizeof name, "com.example.ipswrun.register.null.%d", getpid());
	printf("no port: register %d\n", bootstrap_register(bootstrap_port, name, MACH_PORT_NULL));
	printf("  again %d\n", bootstrap_register(bootstrap_port, name, MACH_PORT_NULL));
	printf("  with a port %d\n", bootstrap_register(bootstrap_port, name, receive()));
	look("  itself", name);
	checkin("  itself", name);
	child(name);
	return 0;
}
