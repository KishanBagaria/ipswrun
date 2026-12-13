// Domain lookup and parent relationships in an ordinary macOS login.
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <unistd.h>
#include <xpc/xpc.h>

typedef struct _xpc_pipe_s *xpc_pipe_t;
xpc_pipe_t xpc_pipe_create_from_port(mach_port_t, uint64_t);
int _xpc_pipe_interface_routine(xpc_pipe_t, uint64_t, xpc_object_t, xpc_object_t *, uint64_t);
mach_port_t xpc_dictionary_copy_mach_send(xpc_object_t, const char *);

int main(void) {
	xpc_pipe_t pipe = xpc_pipe_create_from_port(bootstrap_port, 0);
	mach_port_t user = 0;
	enum { own, root, missing, wrong, noType, login, otherDomain, noHandle, rootDomain, absentDomain, again };
	for (int i = own; i <= again; i++) {
		xpc_object_t msg = xpc_dictionary_create_empty(), reply = NULL;
		if (i != noHandle) xpc_dictionary_set_uint64(msg, "handle",
		    i == otherDomain ? getuid() : i == absentDomain ? UINT32_MAX : 0);
		if (i != noType) xpc_dictionary_set_uint64(msg, "type", i == login ? 7 : (i == otherDomain || i == rootDomain || i == absentDomain) ? 2 : 1);
		if (i == wrong) xpc_dictionary_set_int64(msg, "uid", getuid());
		else if (i != missing) xpc_dictionary_set_uint64(msg, "uid", i == root ? 0 : getuid());
		if (_xpc_pipe_interface_routine(pipe, 209, msg, &reply, 0) || !reply) return 1;
		mach_port_t port = xpc_dictionary_copy_mach_send(reply, "port");
		if (i == own) user = port;
		printf("%d keys %zu error %lld user %d\n", i, xpc_dictionary_get_count(reply),
		       xpc_dictionary_get_int64(reply, "error"), port && port == user);
		xpc_release(reply);
		xpc_release(msg);
	}
	mach_port_t first, system, parent;
	if (!user || bootstrap_parent(bootstrap_port, &first) || bootstrap_parent(user, &system) ||
	    bootstrap_parent(system, &parent)) return 2;
	printf("user parent of login %d distinct %d system stable %d\n",
	       first == user, user != bootstrap_port && system != user && system != bootstrap_port, system == parent);
	const char *names[] = {"com.apple.cfprefsd.agent", "com.apple.cfprefsd.daemon", "com.example.nowhere"};
	for (int i = 0; i < 3; i++) {
		mach_port_t a = 0, b = 0, c = 0;
		int ra = bootstrap_look_up(bootstrap_port, names[i], &a);
		int rb = bootstrap_look_up(user, names[i], &b);
		int rc = bootstrap_look_up(system, names[i], &c);
		printf("%s %d %d %d same %d\n", names[i], ra, rb, rc, a == b && b == c);
	}
	// An explicit user domain is resolved before the service name.
	for (int legacy = 0; legacy <= 1; legacy++) {
		int routine = legacy ? 804 : 207;
		enum { agent, daemon, unknown, foreign, absent, unnamed };
		for (int i = agent; i <= unnamed; i++) {
			xpc_object_t msg = xpc_dictionary_create_empty(), reply = NULL;
			xpc_dictionary_set_uint64(msg, "type", 2);
			if (i != unnamed) xpc_dictionary_set_uint64(msg, "handle",
			    i == foreign ? 0 : i == absent ? UINT32_MAX : getuid());
			xpc_dictionary_set_string(msg, "name", names[i <= unknown ? i : agent]);
			xpc_dictionary_set_uint64(msg, "flags", routine == 207 ? 512 : 0);
			if (routine == 804) xpc_dictionary_set_uint64(msg, "lookup-handle", 0);
			if (_xpc_pipe_interface_routine(pipe, routine, msg, &reply, 0) || !reply) return 3;
			printf("%d case %d keys %zu error %lld port %d\n", routine, i, xpc_dictionary_get_count(reply),
			       xpc_dictionary_get_int64(reply, "error"), !!xpc_dictionary_copy_mach_send(reply, "port"));
			xpc_release(reply);
			xpc_release(msg);
		}
	}
	return 0;
}
