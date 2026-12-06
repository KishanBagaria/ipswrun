// What launchd says to a process that asks what the service bundle it is the program of says of
// it (routine 718, as libxpc's xpc_main asks), when launchd did not start the process: error 135,
// each time it asks.
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <stdlib.h>
#include <xpc/xpc.h>

typedef struct _xpc_pipe_s *xpc_pipe_t;
xpc_pipe_t xpc_pipe_create_from_port(mach_port_t port, uint64_t flags);
int _xpc_pipe_interface_routine(xpc_pipe_t pipe, uint64_t routine, xpc_object_t message, xpc_object_t *reply, uint64_t flags);

int main(void) {
	xpc_pipe_t launchd = xpc_pipe_create_from_port(bootstrap_port, 0);
	for (int i = 0; i < 2; i++) {
		xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0), reply = NULL;
		xpc_dictionary_set_bool(message, "self", true);
		xpc_dictionary_set_uint64(message, "type", 6);
		int r = _xpc_pipe_interface_routine(launchd, 718, message, &reply, 0);
		printf("asked: %d", r);
		if (reply != NULL) {
			printf(", %zu said, error %lld, identifier %s", xpc_dictionary_get_count(reply), xpc_dictionary_get_int64(reply, "error"),
			       xpc_dictionary_get_string(reply, "identifier") ? "there" : "not there");
		}
		printf("\n");
	}
	return 0;
}
