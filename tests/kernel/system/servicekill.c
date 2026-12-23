// What launchd answers a process that has a signal sent to a service of its own domain
// (xpc_connection_kill, routine 812): of one of Apple's that runs, which nobody may, of one that
// has ended, of an instance of one, of one that was not started and of a name of none; and to a job
// of the user's domain, by its label.
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>
#include <uuid/uuid.h>
#include <xpc/xpc.h>

extern int _xpc_domain_routine(int, xpc_object_t, xpc_object_t *) __attribute__((weak_import));
extern void xpc_connection_set_instance(xpc_connection_t, uuid_t) __attribute__((weak_import));

static int answer(const char *name, uint64_t type, uint64_t handle, int64_t sig) {
	xpc_object_t q = xpc_dictionary_create(NULL, NULL, 0), reply = NULL;
	if (name) xpc_dictionary_set_string(q, "name", name);
	xpc_dictionary_set_uint64(q, "type", type);
	xpc_dictionary_set_uint64(q, "handle", handle);
	xpc_dictionary_set_int64(q, "signal", sig);
	return _xpc_domain_routine(812, q, &reply);
}

static void ask(const char *what, const char *name, uint64_t type, uint64_t handle, int64_t sig) {
	printf("%s, signal %lld: %d\n", what, sig, answer(name, type, handle, sig));
}

// until asks until the answer is another than one, for 20 seconds at most.
static int until(const char *name, int not) {
	int got = not;
	for (int i = 0; i < 200 && got == not; i++) {
		if (i) usleep(100000);
		got = answer(name, 5, getpid(), SIGKILL);
	}
	return got;
}

static xpc_connection_t started(const char *name, unsigned char *instance) {
	xpc_connection_t c = xpc_connection_create(name, NULL);
	if (instance) xpc_connection_set_instance(c, instance);
	xpc_connection_set_event_handler(c, ^(xpc_object_t e) { (void)e; });
	xpc_connection_activate(c);
	xpc_connection_send_message(c, xpc_dictionary_create(NULL, NULL, 0));
	return c;
}

int main(void) {
	if (!_xpc_domain_routine || !xpc_connection_set_instance) return 2;
	if (!dlopen("/System/Library/Frameworks/WebKit.framework/WebKit", RTLD_NOW)) return 3;
	const char *gpu = "com.apple.WebKit.GPU", *net = "com.apple.WebKit.Networking";
	pid_t me = getpid();

	xpc_connection_t c = started(net, NULL);
	printf("a service once it runs: %d\n", until(net, 3));
	ask("again", net, 5, me, SIGKILL);
	ask("again", net, 5, me, SIGTERM);
	ask("again", net, 5, me, 0);
	ask("again", net, 5, me, 32);
	ask("again", net, 5, me, -1);
	ask("no name", NULL, 5, me, SIGKILL);
	ask("no name in another process's domain", NULL, 5, 1, SIGKILL);
	ask("in another process's domain", net, 5, 1, SIGKILL);
	ask("in another process's domain", net, 5, 1, 0);
	ask("in the user's domain", net, 7, 0, SIGKILL);
	xpc_connection_cancel(c);
	printf("once it has ended: %d\n", until(net, 1));

	ask("a bundle not started", gpu, 5, me, SIGKILL);
	ask("no such bundle", "com.example.ipswrun.none", 5, me, SIGKILL);
	ask("no such bundle", "com.example.ipswrun.none", 5, me, 0);

	uuid_t id;
	uuid_string_t text;
	char name[128];
	uuid_parse("9E790677-AE35-462C-8A32-6BC25182A075", id);
	uuid_unparse_upper(id, text);
	snprintf(name, sizeof name, "%s.%s", gpu, text);
	ask("an instance not started", name, 5, me, SIGKILL);
	c = started(gpu, id);
	int first = until(name, 113);
	printf("an instance once it runs: %d\n", first == 3 ? until(name, 3) : first);
	ask("its bundle, with no instance", gpu, 5, me, SIGKILL);
	xpc_connection_cancel(c);
	printf("once it has ended: %d\n", until(name, 1));
	sleep(2);
	ask("and two seconds later", name, 5, me, SIGKILL);

	// The user's own agents, by their labels: SIGWINCH, which does nothing to one it did reach.
	c = started("com.apple.pasteboard.1", NULL);
	first = 3;
	for (int i = 0; i < 200 && first == 3; i++) {
		if (i) usleep(100000);
		first = answer("com.apple.pboard", 7, 0, SIGWINCH);
	}
	printf("an agent that runs: %d\n", first);
	xpc_connection_cancel(c);
	ask("again", "com.apple.pboard", 7, 0, 0);
	ask("an agent that does not run", "com.apple.ScreenReaderUIServer", 7, 0, SIGWINCH);
	ask("an agent of the Background session", "com.apple.cfprefsd.xpc.agent", 7, 0, SIGWINCH);
	ask("a daemon", "com.apple.cfprefsd.xpc.daemon", 7, 0, SIGWINCH);
	return 0;
}
