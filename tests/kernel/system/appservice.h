#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <xpc/xpc.h>

extern mach_port_t bootstrap_port;
extern kern_return_t bootstrap_look_up(mach_port_t, const char *, mach_port_t *);

static void ask(const char *name, const char *when) {
	mach_port_t port = MACH_PORT_NULL;
	printf("%s, bootstrap_look_up: %d\n", when, bootstrap_look_up(bootstrap_port, name, &port));
	xpc_connection_t c = xpc_connection_create(name, NULL);
	xpc_connection_set_event_handler(c, ^(xpc_object_t e) {
	  (void)e;
	});
	xpc_connection_resume(c);
	// Read the callback result only after it signals completion.
	__block const char *said = NULL;
	dispatch_semaphore_t answered = dispatch_semaphore_create(0);
	xpc_connection_send_message_with_reply(c, xpc_dictionary_create(NULL, NULL, 0), dispatch_get_global_queue(0, 0), ^(xpc_object_t reply) {
	  said = strdup(xpc_get_type(reply) == XPC_TYPE_ERROR ? xpc_dictionary_get_string(reply, XPC_ERROR_KEY_DESCRIPTION) : "a reply");
	  dispatch_semaphore_signal(answered);
	});
	long timeout = dispatch_semaphore_wait(answered, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC));
	printf("%s, a connection: %s\n", when, timeout ? "no answer in 30 seconds" : said);
	xpc_connection_cancel(c);
}

static int probe(const char *name, const char *framework, const char *path) {
	char before[128];
	snprintf(before, sizeof before, "before %s is loaded", framework);
	ask(name, before);
	if (!dlopen(path, RTLD_NOW)) {
		printf("no %s: %s\n", framework, dlerror());
		return 1;
	}
	ask(name, "after");
	return 0;
}
