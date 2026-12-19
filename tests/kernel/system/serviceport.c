// Run as a job providing com.example.ipswrun.serviceport. On macOS,
// set _ExperimentalNonLaunching in MachServices to compare the two
// kinds of check-in. Keep the rights so a duplicate cannot reuse them.
#include <mach/mach.h>
#include <stdio.h>
#include <xpc/xpc.h>

extern int _xpc_domain_routine(int, xpc_object_t, xpc_object_t *) __attribute__((weak_import));
extern mach_port_t xpc_dictionary_extract_mach_recv(xpc_object_t, const char *);

int main(void) {
	if (!_xpc_domain_routine) return 2;
	const int flags[] = {512, 512, 0, 0, 512, 256, 768};
	for (int i = 0; i < 7; i++) {
		xpc_object_t q = xpc_dictionary_create(NULL, NULL, 0), reply = NULL;
		xpc_dictionary_set_string(q, "name", "com.example.ipswrun.serviceport");
		xpc_dictionary_set_uint64(q, "type", 6);
		xpc_dictionary_set_uint64(q, "handle", 0);
		xpc_dictionary_set_uint64(q, "flags", flags[i]);
		int error = _xpc_domain_routine(805, q, &reply);
		printf("flags %d result %d", flags[i], error);
		if (reply) {
			printf(" fields %zu quiet %d", xpc_dictionary_get_count(reply),
			       xpc_dictionary_get_bool(reply, "non-launching"));
			mach_port_t port = xpc_dictionary_extract_mach_recv(reply, "port");
			mach_port_status_t status = {0};
			mach_msg_type_number_t count = MACH_PORT_RECEIVE_STATUS_COUNT;
			if (mach_port_get_attributes(mach_task_self(), port, MACH_PORT_RECEIVE_STATUS,
			                             (mach_port_info_t)&status, &count)) return 3;
			printf(" limit %u senders %d", status.mps_qlimit, status.mps_srights);
		}
		printf("\n");
	}
	return 0;
}
