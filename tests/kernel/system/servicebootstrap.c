// What launchd answers a process that gives a dictionary to its connection to a service of its own
// domain (xpc_connection_set_bootstrap, routine 710): of a service bundle of an image it loaded,
// whether looked up or not, of a name of none, of another process's domain and of its user's.
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
#include <xpc/xpc.h>

extern int _xpc_domain_routine(int, xpc_object_t, xpc_object_t *) __attribute__((weak_import));

static void ask(const char *what, const char *name, uint64_t type, uint64_t handle, int bootstrap) {
	xpc_object_t q = xpc_dictionary_create(NULL, NULL, 0), reply = NULL;
	xpc_dictionary_set_string(q, "name", name);
	xpc_dictionary_set_uint64(q, "type", type);
	xpc_dictionary_set_uint64(q, "handle", handle);
	if (bootstrap) {
		xpc_object_t b = xpc_dictionary_create(NULL, NULL, 0);
		xpc_dictionary_set_string(b, "given", "yes");
		xpc_dictionary_set_value(q, "bootstrap", b);
	}
	int error = _xpc_domain_routine(710, q, &reply);
	printf("%s: %d", what, error);
	if (reply) printf(" with %zu fields", xpc_dictionary_get_count(reply));
	printf("\n");
}

int main(void) {
	if (!_xpc_domain_routine) return 2;
	if (!dlopen("/System/Library/Frameworks/Metal.framework/Metal", RTLD_NOW)) return 3;
	if (!dlopen("/System/Library/Frameworks/WebKit.framework/WebKit", RTLD_NOW)) return 4;
	// A message to Metal's compiler service has libxpc tell launchd of the images it loaded.
	xpc_connection_t c = xpc_connection_create("com.apple.MTLCompilerService", NULL);
	xpc_connection_set_event_handler(c, ^(xpc_object_t e) { (void)e; });
	xpc_connection_activate(c);
	xpc_release(xpc_connection_send_message_with_reply_sync(c, xpc_dictionary_create(NULL, NULL, 0)));
	pid_t me = getpid();
	ask("a bundle looked up", "com.apple.MTLCompilerService", 5, me, 1);
	ask("again, with no dictionary", "com.apple.MTLCompilerService", 5, me, 0);
	ask("a bundle not looked up", "com.apple.WebKit.GPU", 5, me, 1);
	ask("no such bundle", "com.example.ipswrun.none", 5, me, 1);
	ask("another process's domain", "com.apple.MTLCompilerService", 5, 1, 1);
	ask("the user's domain", "com.apple.MTLCompilerService", 7, 0, 1);
	xpc_connection_cancel(c);
	return 0;
}
