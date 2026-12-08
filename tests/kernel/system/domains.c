// launchd's domains: a user's program finds an agent's service and a daemon's in its own
// domain, and in the system's (a connection made privileged) a daemon's only. cfprefsd is
// both: its agent's name is the user's, its daemon's the system's.
#include <stdio.h>
#include <string.h>
#include <xpc/xpc.h>
#include <servers/bootstrap.h>
#include <mach/mach.h>
#include <dispatch/dispatch.h>
static void conn(const char *name, uint64_t flags) {
	xpc_connection_t c = xpc_connection_create_mach_service(name, 0, flags);
	xpc_connection_set_event_handler(c, ^(xpc_object_t e) {});
	xpc_connection_resume(c);
	xpc_object_t m = xpc_dictionary_create(0, 0, 0);
	xpc_dictionary_set_string(m, "probe", "x");
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	// A service that is there answers at once on a Mac; started under an emulated CPU, cfprefsd
	// takes most of a minute to, so it is given two.
	__block const char *said = "no answer in 2 minutes";
	xpc_connection_send_message_with_reply(c, m, dispatch_get_global_queue(0, 0), ^(xpc_object_t r) {
		if (r == XPC_ERROR_CONNECTION_INVALID) said = "no such service (connection invalid)";
		else if (r == XPC_ERROR_CONNECTION_INTERRUPTED) said = "there, and hung up (interrupted)";
		else if (xpc_get_type(r) == XPC_TYPE_ERROR) said = "another error";
		else said = "there, and answered";
		dispatch_semaphore_signal(done);
	});
	dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 120 * NSEC_PER_SEC));
	printf("  %s, %s: %s\n", name, flags ? "of the system's (privileged)" : "its own", said);
	xpc_connection_cancel(c);
}
int main(void) {
	const char *names[] = {"com.apple.cfprefsd.agent", "com.apple.cfprefsd.daemon", "com.example.none"};
	for (int i = 0; i < 3; i++) {
		mach_port_t p = 0;
		kern_return_t k = bootstrap_look_up(bootstrap_port, names[i], &p);
		printf("%s looked up: %d\n", names[i], k);
		conn(names[i], 0); conn(names[i], XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
	}
	return 0;
}
