// Read launchd's job values from a process started outside launchd.
#include <mach/mach.h>
#include <stdio.h>
#include <unistd.h>
#include <xpc/xpc.h>

typedef struct _xpc_pipe_s *xpc_pipe_t;
xpc_pipe_t xpc_pipe_create_from_port(mach_port_t port, uint64_t flags);
int _xpc_pipe_interface_routine(xpc_pipe_t pipe, uint64_t routine, xpc_object_t message, xpc_object_t *reply, uint64_t flags);

int main(void) {
	xpc_pipe_t pipe = xpc_pipe_create_from_port(bootstrap_port, 0);
	for (int self = 0; self <= 1; self++) {
		for (int key = 1; key <= 26; key++) {
			xpc_object_t msg = xpc_dictionary_create_empty(), reply = NULL;
			xpc_dictionary_set_bool(msg, "get", true);
			xpc_dictionary_set_uint64(msg, "outgsk", key);
			xpc_dictionary_set_uint64(msg, "type", 7);
			xpc_dictionary_set_uint64(msg, "handle", 0);
			if (self) xpc_dictionary_set_bool(msg, "self", true);
			int rc = _xpc_pipe_interface_routine(pipe, 301, msg, &reply, 0);
			if (rc || !reply) return 1;
			xpc_object_t out = xpc_dictionary_get_value(reply, "out");
			printf("self %d key %d ", self, key);
			xpc_object_t error = xpc_dictionary_get_value(reply, "error");
			if (out && error) return 3;
			if (!out) {
				if (!error || xpc_get_type(error) != XPC_TYPE_INT64) return 4;
				printf("error %lld\n", xpc_dictionary_get_int64(reply, "error"));
			} else if (xpc_get_type(out) == XPC_TYPE_STRING) {
				printf("string %s\n", xpc_string_get_string_ptr(out));
			} else if (xpc_get_type(out) == XPC_TYPE_INT64) {
				int64_t value = xpc_int64_get_value(out);
				if (key == 3) printf("own uid %d\n", value == getuid());
				else printf("integer %lld\n", value);
			} else return 2;
			xpc_release(reply);
			xpc_release(msg);
		}
	}
	return 0;
}
