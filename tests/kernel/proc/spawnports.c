// The special ports a new task starts with: where it finds launchd (its bootstrap port) and the
// debugger's port. A program a process starts finds launchd where its parent does, unless the
// start names another port for it (posix_spawnattr_setspecialport_np), as launchd does for each
// job it starts; so does a copy (fork) and a program a process becomes (exec). The debugger's port
// is handed on too, as measured, though the source has ipc_task_init leave it out. The ports whose messages are to make it more important, which launchd names
// for the ports of a job's services, are checked. Each started program sends a message to where
// it finds launchd, or to its debugger's port, and ends; the parent waits for the message on a
// port of its own. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <mach/task_special_ports.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
extern int posix_spawnattr_setspecialport_np(posix_spawnattr_t *, mach_port_t, int);
extern int posix_spawnattr_set_importancewatch_port_np(posix_spawnattr_t *, int, mach_port_t *);

enum { SAID = 4242 };
static char self[1024];

static mach_port_t receiver(void) {
	mach_port_t port = 0;
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
	mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
	return port;
}

// What came to `port` within `ms` milliseconds: the message's id, or what the receive said.
static const char *heard(mach_port_t port, mach_msg_timeout_t ms) {
	struct {
		mach_msg_header_t header;
		mach_msg_trailer_t trailer;
	} in = {0};
	kern_return_t r = mach_msg(&in.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof in, port, ms, MACH_PORT_NULL);
	static char said[64];
	if (r != KERN_SUCCESS) {
		snprintf(said, sizeof said, "nothing (%#x)", r);
	} else {
		snprintf(said, sizeof said, "a message, %s", in.header.msgh_id == SAID ? "the program's" : "another");
	}
	return said;
}

// What it has for the debugger's port.
static const char *debugger(void) {
	mach_port_t port = 0;
	kern_return_t r = task_get_special_port(mach_task_self(), TASK_DEBUG_CONTROL_PORT, &port);
	return r != KERN_SUCCESS ? "an error" : MACH_PORT_VALID(port) ? "a port" : "none";
}

// Sends the message the parent waits for to `port`.
static void tell(mach_port_t port) {
	mach_msg_header_t out = {
		.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0),
		.msgh_size = sizeof out,
		.msgh_remote_port = port,
		.msgh_id = SAID,
	};
	mach_msg(&out, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof out, 0, MACH_PORT_NULL, 5000, MACH_PORT_NULL);
}

// Starts this program in `role`, with the attributes given; the error, or 0.
static int start(posix_spawnattr_t *attr, pid_t *pid, char *role) {
	char *argv[] = {self, role, NULL};
	return posix_spawn(pid, self, NULL, attr, argv, environ);
}

static const char *how(int error) {
	return error ? strerror(error) : "started";
}

static void reap(pid_t pid, int error) {
	if (error == 0) {
		waitpid(pid, NULL, 0);
	}
}

int main(int argc, char **argv) {
	task_t me = mach_task_self();
	uint32_t size = sizeof self;
	_NSGetExecutablePath(self, &size);
	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc > 1 && strcmp(argv[1], "tell") == 0) {
		mach_port_t launchd = 0;
		task_get_special_port(me, TASK_BOOTSTRAP_PORT, &launchd);
		tell(launchd);
		return 0;
	}
	if (argc > 1 && strcmp(argv[1], "debugger") == 0) {
		mach_port_t port = 0;
		task_get_special_port(me, TASK_DEBUG_CONTROL_PORT, &port);
		tell(port);
		return 0;
	}

	mach_port_t first = 0, parents = receiver(), named = receiver();
	task_get_special_port(me, TASK_BOOTSTRAP_PORT, &first);
	task_set_special_port(me, TASK_BOOTSTRAP_PORT, parents);
	pid_t pid = 0;
	int error = start(NULL, &pid, "tell");
	printf("with its parent's set to a port of the parent's: %s; that port hears %s\n", how(error), heard(parents, 5000));
	reap(pid, error);

	if ((pid = fork()) == 0) {
		char *args[] = {self, "tell", NULL};
		execve(self, args, environ);
		_exit(1);
	}
	printf("a copy of it that becomes the program: that port hears %s\n", heard(parents, 5000));
	waitpid(pid, NULL, 0);

	posix_spawnattr_t attr;
	posix_spawnattr_init(&attr);
	posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC);
	if ((pid = fork()) == 0) {
		start(&attr, NULL, "tell");
		_exit(1);
	}
	printf("a copy of it that becomes the program by posix_spawn: that port hears %s\n", heard(parents, 5000));
	waitpid(pid, NULL, 0);
	posix_spawnattr_destroy(&attr);

	posix_spawnattr_init(&attr);
	int set = posix_spawnattr_setspecialport_np(&attr, named, TASK_BOOTSTRAP_PORT);
	error = start(&attr, &pid, "tell");
	printf("with another named for it: %d, %s; the one named hears %s", set, how(error), heard(named, 5000));
	printf(", the parent's %s\n", heard(parents, 500));
	reap(pid, error);
	posix_spawnattr_destroy(&attr);

	task_set_special_port(me, TASK_BOOTSTRAP_PORT, first);
	posix_spawnattr_init(&attr);
	posix_spawnattr_setspecialport_np(&attr, 0x12345, TASK_BOOTSTRAP_PORT);
	error = start(&attr, &pid, "tell");
	printf("with a name that is no right named for it: %s\n", how(error));
	reap(pid, error);
	posix_spawnattr_destroy(&attr);

	posix_spawnattr_init(&attr);
	posix_spawnattr_setspecialport_np(&attr, MACH_PORT_NULL, TASK_BOOTSTRAP_PORT);
	error = start(&attr, &pid, "tell");
	printf("with none named for it: %s\n", how(error));
	reap(pid, error);
	posix_spawnattr_destroy(&attr);

	mach_port_t watched[] = {named, MACH_PORT_NULL};
	posix_spawnattr_init(&attr);
	posix_spawnattr_setspecialport_np(&attr, parents, TASK_BOOTSTRAP_PORT);
	set = posix_spawnattr_set_importancewatch_port_np(&attr, 2, watched);
	error = start(&attr, &pid, "tell");
	printf("with a port of the parent's and none watched for its importance: %d, %s; it hears %s\n", set, how(error), heard(parents, 5000));
	reap(pid, error);
	posix_spawnattr_destroy(&attr);

	mach_port_t nothing[] = {0x12345};
	posix_spawnattr_init(&attr);
	posix_spawnattr_setspecialport_np(&attr, parents, TASK_BOOTSTRAP_PORT);
	posix_spawnattr_set_importancewatch_port_np(&attr, 1, nothing);
	error = start(&attr, &pid, "tell");
	printf("with a name that is no right watched: %s\n", how(error));
	reap(pid, error);
	posix_spawnattr_destroy(&attr);

	mach_port_t many[129];
	for (int i = 0; i < 129; i++) {
		many[i] = MACH_PORT_NULL;
	}
	posix_spawnattr_init(&attr);
	set = posix_spawnattr_set_importancewatch_port_np(&attr, 128, many);
	error = start(&attr, &pid, "tell");
	printf("with 128 watched: %d, %s;", set, how(error));
	reap(pid, error);
	posix_spawnattr_destroy(&attr);
	posix_spawnattr_init(&attr);
	set = posix_spawnattr_set_importancewatch_port_np(&attr, 129, many);
	error = start(&attr, &pid, "tell");
	printf(" with 129: %d, %s\n", set, how(error));
	reap(pid, error);
	posix_spawnattr_destroy(&attr);

	printf("the debugger's port of a program started: %s;", debugger());
	kern_return_t r = task_set_special_port(me, TASK_DEBUG_CONTROL_PORT, named);
	printf(" set to a port of its own: %#x, and then %s\n", r, debugger());
	error = start(NULL, &pid, "debugger");
	printf("a program it starts: %s; that port hears %s\n", how(error), heard(named, 2000));
	reap(pid, error);
	if ((pid = fork()) == 0) {
		mach_port_t port = 0;
		task_get_special_port(me, TASK_DEBUG_CONTROL_PORT, &port);
		tell(port);
		char *args[] = {self, "debugger", NULL};
		execve(self, args, environ);
		_exit(1);
	}
	printf("a copy of it: that port hears %s", heard(named, 2000));
	printf("; and from the program it becomes, %s\n", heard(named, 2000));
	waitpid(pid, NULL, 0);
	r = task_set_special_port(me, TASK_DEBUG_CONTROL_PORT, MACH_PORT_NULL);
	posix_spawnattr_init(&attr);
	set = posix_spawnattr_setspecialport_np(&attr, named, TASK_DEBUG_CONTROL_PORT);
	error = start(&attr, &pid, "debugger");
	printf("with none of its own (%#x), a program started with that port named for the debugger's: %d, %s; it hears %s\n", r, set, how(error), heard(named, 2000));
	reap(pid, error);
	posix_spawnattr_destroy(&attr);
	return 0;
}
