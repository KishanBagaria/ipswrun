// What launchd answers a program it did not start that asks for sockets (launch_activate_socket,
// routine 805 with flags 32): it has none, whatever the name.
#include <launch.h>
#include <stdio.h>
#include <stdlib.h>
#include <xpc/xpc.h>
extern int _xpc_domain_routine(int routine, xpc_object_t request, xpc_object_t *reply) __attribute__((weak_import)); // not there on macOS 11
static void raw(const char *what, const char *name, int flags, int typed) {
	if (!_xpc_domain_routine) { printf("%s: no such routine to ask by\n", what); return; }
	xpc_object_t q = xpc_dictionary_create(0, 0, 0), reply = NULL;
	if (name) xpc_dictionary_set_string(q, "name", name);
	xpc_dictionary_set_uint64(q, "flags", flags);
	if (typed) { xpc_dictionary_set_uint64(q, "type", 6); xpc_dictionary_set_uint64(q, "handle", 0); }
	int r = _xpc_domain_routine(805, q, &reply);
	printf("%s: %d%s\n", what, r, reply ? ", answered" : "");
}
int main(void) {
	int *fds = NULL; size_t n = 7;
	int r = launch_activate_socket("Listeners", &fds, &n);
	printf("Listeners: %d, %zu\n", r, n);
	r = launch_activate_socket("Listeners", &fds, &n);
	printf("again: %d, %zu\n", r, n);
	raw("with no type", "Listeners", 32, 0);
	raw("as it is asked", "Listeners", 32, 1);
	raw("no name", NULL, 32, 1);
	raw("an empty name", "", 32, 1);
	return 0;
}
