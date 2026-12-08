// A framework's XPC service of the type Application (UIFoundation's nsattributedstringagent):
// launchd finds it for a connection of a process that has loaded the framework, in that
// process's own domain, and not before; bootstrap_look_up finds it neither before nor after.
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <string.h>
#include <xpc/xpc.h>

static const char *name = "com.apple.textkit.nsattributedstringagent";

static void ask(const char *when) {
	mach_port_t port = MACH_PORT_NULL;
	printf("%s, bootstrap_look_up: %d\n", when, bootstrap_look_up(bootstrap_port, name, &port));
	xpc_connection_t c = xpc_connection_create(name, NULL);
	xpc_connection_set_event_handler(c, ^(xpc_object_t e) {
	  (void)e;
	});
	xpc_connection_resume(c);
	// Waited for a while only: a service that never answers is said so, and the rest goes on.
	__block const char *said = "no answer in 30 seconds";
	dispatch_semaphore_t answered = dispatch_semaphore_create(0);
	xpc_connection_send_message_with_reply(c, xpc_dictionary_create(NULL, NULL, 0), dispatch_get_global_queue(0, 0), ^(xpc_object_t reply) {
	  said = strdup(xpc_get_type(reply) == XPC_TYPE_ERROR ? xpc_dictionary_get_string(reply, XPC_ERROR_KEY_DESCRIPTION) : "a reply");
	  dispatch_semaphore_signal(answered);
	});
	dispatch_semaphore_wait(answered, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC));
	printf("%s, a connection: %s\n", when, said);
	xpc_connection_cancel(c);
}

int main(void) {
	ask("before UIFoundation is loaded");
	if (!dlopen("/System/Library/PrivateFrameworks/UIFoundation.framework/UIFoundation", RTLD_NOW)) {
		printf("no UIFoundation: %s\n", dlerror());
		return 1;
	}
	ask("after");
	return 0;
}
