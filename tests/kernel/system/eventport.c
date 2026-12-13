// Check in for an event stream as libxpc does. Run directly and as a
// launchd job with com.apple.iokit.matching in LaunchEvents. Keep each
// receive right for a duplicate check-in, then return it to launchd.
// A retained send right should still identify the same port.
#include <mach/mach.h>
#include <stdio.h>
#include <unistd.h>
#include <xpc/xpc.h>

extern int _xpc_domain_routine(int, xpc_object_t, xpc_object_t *) __attribute__((weak_import));
extern mach_port_t xpc_dictionary_extract_mach_recv(xpc_object_t, const char *);

static int check(const char *stream) {
	mach_port_t first = MACH_PORT_NULL;
	for (int i = 1; i <= 3; i++) {
		if (i == 3 && first && mach_port_mod_refs(mach_task_self(), first, MACH_PORT_RIGHT_RECEIVE, -1)) return 4;
		if (i == 3 && first) usleep(150000);
		xpc_object_t q = xpc_dictionary_create(NULL, NULL, 0), reply = NULL;
		xpc_dictionary_set_string(q, "name", stream);
		xpc_dictionary_set_uint64(q, "type", 6);
		xpc_dictionary_set_uint64(q, "handle", 0);
		xpc_dictionary_set_uint64(q, "flags", 16);
		int error = _xpc_domain_routine(805, q, &reply);
		xpc_release(q);
		printf("%s check-in %d result %d", stream, i, error);
		if (reply) {
			printf(" fields %zu", xpc_dictionary_get_count(reply));
			mach_port_t port = xpc_dictionary_extract_mach_recv(reply, "port");
			xpc_release(reply);
			if (i == 1) {
				first = port;
				if (mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND)) return 5;
				mach_msg_header_t msg = {.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0),
				    .msgh_size = sizeof msg, .msgh_remote_port = port, .msgh_id = 42};
				if (mach_msg_send(&msg)) return 6;
			}
			mach_port_status_t status = {0};
			mach_msg_type_number_t count = MACH_PORT_RECEIVE_STATUS_COUNT;
			if (mach_port_get_attributes(mach_task_self(), port, MACH_PORT_RECEIVE_STATUS,
			                             (mach_port_info_t)&status, &count)) return 3;
			printf(" limit %u senders %d", status.mps_qlimit, status.mps_srights);
			if (i == 3) {
				printf(" same %d", port == first);
				union { mach_msg_header_t h; unsigned char data[1024]; } msg;
				do {
					if (mach_msg(&msg.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof msg, port, 0, MACH_PORT_NULL)) return 7;
				} while (msg.h.msgh_id != 42);
				printf(" queued %d", msg.h.msgh_size == sizeof msg.h);
			}
		}
		printf("\n");
	}
	return 0;
}

int main(void) {
	if (!_xpc_domain_routine) return 2;
	int rc = check("com.apple.iokit.matching");
	return rc ? rc : check("com.example.ipswrun.undeclared");
}
