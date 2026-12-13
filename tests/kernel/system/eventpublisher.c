// Guest only. Start the release's uarpd and remoted through their Mach services.
// The array and dictionary forms of PublishesEvents supply tokens to a
// subscriber. The descriptor shapes come from the shipped subscriber jobs.
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <xpc/xpc.h>

extern kern_return_t bootstrap_look_up(mach_port_t, const char *, mach_port_t *);
extern xpc_object_t xpc_copy_event(const char *, const char *);
typedef struct _xpc_pipe_s *xpc_pipe_t;
xpc_pipe_t xpc_pipe_create_from_port(mach_port_t, uint64_t);
int _xpc_pipe_interface_routine(xpc_pipe_t, uint64_t, xpc_object_t, xpc_object_t *, uint64_t);

static int subscription(xpc_pipe_t pipe, const char *stream, xpc_object_t descriptor, int published) {
	xpc_object_t q = xpc_dictionary_create(NULL, NULL, 0), reply = NULL;
	const char *name = "com.example.ipswrun.subscription";
	xpc_dictionary_set_string(q, "stream", stream);
	xpc_dictionary_set_string(q, "name", name);
	xpc_dictionary_set_uint64(q, "flags", 0);
	if (descriptor) xpc_dictionary_set_value(q, "descriptor", descriptor);
	int rc = _xpc_pipe_interface_routine(pipe, 400, q, &reply, 0);
	xpc_release(q);
	if (rc || !reply || xpc_dictionary_get_int64(reply, "error")) return 1;
	xpc_object_t token = xpc_dictionary_get_value(reply, "token");
	int ok = token && xpc_get_type(token) == XPC_TYPE_UINT64 && (xpc_uint64_get_value(token) != 0) == published;
	xpc_release(reply);
	xpc_object_t saved = xpc_copy_event(stream, name);
	if (descriptor ? !saved || !xpc_equal(saved, descriptor) : saved != NULL) ok = 0;
	if (saved) xpc_release(saved);
	return !ok;
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only")) return 1;
	mach_port_t dest, reply;
	// remoted also declares domain-internal streams. Only subscribe to
	// the unrestricted boolean entry in its publisher dictionary.
	if (bootstrap_look_up(bootstrap_port, "com.apple.remoted", &dest)) return 7;
	mach_msg_header_t trigger = {
		.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0),
		.msgh_remote_port = dest, .msgh_size = sizeof trigger,
	};
	if (mach_msg_send(&trigger)) return 8;
	if (bootstrap_look_up(bootstrap_port, "com.apple.uarp.endpoint.control", &dest)) return 2;
	if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &reply)) return 3;
	// Wait until the server processes the message and drops its reply right.
	union { mach_msg_header_t h; unsigned char room[256]; } msg = {0};
	msg.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
	msg.h.msgh_remote_port = dest;
	msg.h.msgh_local_port = reply;
	msg.h.msgh_size = sizeof msg.h;
	if (mach_msg(&msg.h, MACH_SEND_MSG | MACH_RCV_MSG | MACH_RCV_TIMEOUT,
	             sizeof msg.h, sizeof msg, reply, 5000, MACH_PORT_NULL) ||
	    msg.h.msgh_id != MACH_NOTIFY_SEND_ONCE) return 4;

	xpc_pipe_t pipe = xpc_pipe_create_from_port(bootstrap_port, 0);
	const char *streams[] = {"com.apple.uarp.personalization", "com.apple.uarp.endpoint.assetavailable",
	                         "com.example.ipswrun.unpublished"};
	for (int i = 0; i < 3; i++) {
		xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0);
		if (i == 0) {
			xpc_dictionary_set_bool(d, "handleAppleConnect", true);
			xpc_dictionary_set_bool(d, "handleAuthListed", false);
		} else if (i == 1) {
			xpc_dictionary_set_string(d, "uarpTransportDomain", "uarphidd");
		}
		if (subscription(pipe, streams[i], d, i < 2)) return 5;
		xpc_release(d);
	}
	for (int i = 0; i < 3; i++)
		if (subscription(pipe, streams[i], NULL, 0)) return 6;
	const char *stream = "com.apple.remoteservicediscovery.events";
	xpc_object_t event = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_string(event, "AvailableService", "com.example.ipswrun.none");
	if (subscription(pipe, stream, event, 1)) return 9;
	xpc_release(event);
	if (subscription(pipe, stream, NULL, 0)) return 10;
	puts("three published streams, one unpublished, all removed");
	return 0;
}
