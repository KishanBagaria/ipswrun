// The domains launchd keeps for users other than the one at the screen, as root and as a user
// see them: root's lookup in a user's domain makes it, with the user's Background agents, as does
// root's request for its port (209); another user is refused, 144 if the domain is there and 1
// alone if not, the domain of the user at the screen (501) among them. Run as root.
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
#include <xpc/xpc.h>

typedef struct _xpc_pipe_s *xpc_pipe_t;
xpc_pipe_t xpc_pipe_create_from_port(mach_port_t, uint64_t);
int _xpc_pipe_interface_routine(xpc_pipe_t, uint64_t, xpc_object_t, xpc_object_t *, uint64_t);
mach_port_t xpc_dictionary_copy_mach_send(xpc_object_t, const char *);

static xpc_pipe_t pipe_;

static void lookup(int routine, uint64_t uid, const char *name) {
	xpc_object_t msg = xpc_dictionary_create_empty(), reply = NULL;
	xpc_dictionary_set_uint64(msg, "type", 2);
	xpc_dictionary_set_uint64(msg, "handle", uid);
	xpc_dictionary_set_string(msg, "name", name);
	xpc_dictionary_set_uint64(msg, "flags", 0);
	if (routine == 804) xpc_dictionary_set_uint64(msg, "lookup-handle", 0);
	if (_xpc_pipe_interface_routine(pipe_, routine, msg, &reply, 0) || !reply) {
		printf("%d %llu %s: no answer\n", routine, uid, name);
		return;
	}
	printf("uid %d: %d of user %llu, %s: keys %zu error %lld port %d\n", getuid(), routine, uid, name,
	       xpc_dictionary_get_count(reply), xpc_dictionary_get_int64(reply, "error"),
	       !!xpc_dictionary_copy_mach_send(reply, "port"));
	xpc_release(reply);
	xpc_release(msg);
}

int main(void) {
	if (getuid() != 0) {
		printf("run as root\n");
		return 1;
	}
	pipe_ = xpc_pipe_create_from_port(bootstrap_port, 0);
	const char *unknown = "com.example.nowhere", *agent = "com.apple.trustd.agent",
		   *daemon = "com.apple.cfprefsd.daemon", *aqua = "com.apple.dock.server";
	lookup(207, 4321, unknown); // makes the domain
	lookup(804, 4322, unknown);
	lookup(207, 4321, agent); // an agent of Background and Aqua
	lookup(804, 4321, agent);
	lookup(207, 4321, daemon); // the system's
	lookup(207, 4321, aqua);   // an agent of Aqua alone: not loaded there
	lookup(207, 4294967295u, unknown);

	// The port of a user's domain, asked for by root (209), and lookups through it.
	xpc_object_t msg = xpc_dictionary_create_empty(), reply = NULL;
	xpc_dictionary_set_uint64(msg, "type", 1);
	xpc_dictionary_set_uint64(msg, "handle", 0);
	xpc_dictionary_set_uint64(msg, "uid", 4323);
	if (_xpc_pipe_interface_routine(pipe_, 209, msg, &reply, 0) || !reply) return 2;
	mach_port_t domain = xpc_dictionary_copy_mach_send(reply, "port"), port;
	printf("209 of user 4323: error %lld port %d\n", xpc_dictionary_get_int64(reply, "error"), domain != 0);
	const char *names[] = {agent, daemon, aqua, unknown};
	for (int i = 0; i < 4; i++)
		printf("through it, %s: %d\n", names[i], bootstrap_look_up(domain, names[i], &port));

	// A user other than the one at the screen, asking of that one's domain.
	fflush(stdout);
	pid_t child = fork();
	if (child == 0) {
		if (setuid(4325)) _exit(4);
		lookup(207, 501, agent);
		lookup(804, 501, agent);
		fflush(stdout);
		_exit(0);
	}
	int status;
	if (child < 0 || waitpid(child, &status, 0) != child || status) return 4;

	// Another user.
	if (setuid(501)) return 3;
	lookup(207, 4321, agent);
	lookup(804, 4322, unknown);
	lookup(207, 4323, unknown);
	lookup(207, 4324, agent); // a user whose domain nobody made
	lookup(207, 0, unknown);
	return 0;
}
