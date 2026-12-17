// launchd's routine 835, a user's context, as launchctl asuser asks for it: the user's bootstrap
// and the audit session they are logged in to. A user is answered of themselves and refused of
// anyone else (1), and finds the user's services and the system's through the bootstrap. A
// program started with an audit session's port joins it; a port of another kind is EINVAL.
#include <bsm/audit_session.h>
#include <mach/mach.h>
#include <spawn.h>
#include <sys/wait.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <unistd.h>
#include <xpc/xpc.h>

typedef struct _xpc_pipe_s *xpc_pipe_t;
xpc_pipe_t xpc_pipe_create_from_port(mach_port_t, uint64_t);
int _xpc_pipe_interface_routine(xpc_pipe_t, uint64_t, xpc_object_t, xpc_object_t *, uint64_t);
mach_port_t xpc_dictionary_copy_mach_send(xpc_object_t, const char *);

static xpc_object_t ask(xpc_pipe_t pipe, uint64_t routine, uint64_t uid) {
	xpc_object_t msg = xpc_dictionary_create_empty(), reply = NULL;
	xpc_dictionary_set_uint64(msg, "handle", 0);
	xpc_dictionary_set_uint64(msg, "type", 1);
	xpc_dictionary_set_uint64(msg, "uid", uid);
	if (_xpc_pipe_interface_routine(pipe, routine, msg, &reply, 0)) reply = NULL;
	xpc_release(msg);
	return reply;
}

int main(void) {
	xpc_pipe_t pipe = xpc_pipe_create_from_port(bootstrap_port, 0);
	uid_t me = getuid();
	uint64_t uids[] = {me, 0, me + 1};
	for (int i = 0; i < 3; i++) {
		xpc_object_t reply = ask(pipe, 835, uids[i]);
		if (!reply) return 1;
		printf("%s: error %lld bootstrap %d audit %d\n", i == 0 ? "own" : i == 1 ? "root" : "another",
		       xpc_dictionary_get_int64(reply, "error"), xpc_dictionary_get_value(reply, "bootstrap") != NULL,
		       xpc_dictionary_get_value(reply, "audit") != NULL);
		if (i == 0) {
			mach_port_t domain = xpc_dictionary_copy_mach_send(reply, "bootstrap"), found = 0;
			const char *names[] = {"com.apple.cfprefsd.agent", "com.apple.cfprefsd.daemon", "com.example.nowhere"};
			for (int n = 0; n < 3; n++) printf("own: %s %d\n", names[n], bootstrap_look_up(domain, names[n], &found));
		}
		xpc_release(reply);
	}
	char *argv[] = {"/usr/bin/true", NULL};
	extern char **environ;
	mach_port_t ports[] = {audit_session_self(), mach_task_self(), MACH_PORT_NULL};
	for (int i = 0; i < 3; i++) {
		posix_spawnattr_t attr;
		posix_spawnattr_init(&attr);
		int set = posix_spawnattr_setauditsessionport_np(&attr, ports[i]);
		pid_t pid = 0;
		int err = posix_spawn(&pid, argv[0], NULL, &attr, argv, environ), status = -1;
		if (!err) waitpid(pid, &status, 0);
		printf("spawn with %s: set %d spawn %d status %d\n", i == 0 ? "its own session" : i == 1 ? "its task" : "nothing", set, err, status);
		posix_spawnattr_destroy(&attr);
	}
	return 0;
}
