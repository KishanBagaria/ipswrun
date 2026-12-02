// eventset measures what launchd answers xpc_set_event (routine 400) of a job of its own, and
// what xpc_copy_event then reads, for emulator/launchd.go. It is run on a Mac, natively, not in
// ipswrun, as a user's agent (a process launchd did not start is refused with 113, as eventcopy
// shows), and the agent taken away after:
//
//   clang -o /tmp/eventset tests/kernel/system/eventset.c
//   (a plist with Label com.example.ipswrun.eventset, ProgramArguments /tmp/eventset, RunAtLoad
//    and a StandardOutPath, then) launchctl bootstrap gui/$(id -u) <plist>; launchctl bootout gui/$(id -u)/com.example.ipswrun.eventset
//
// xpc_set_event reads the answer and returns nothing, so the request is sent as it sends it,
// through the routine it calls, which takes the subsystem (4) first and is not exported: it is
// 0x1c past _xpc_domain_routine in macOS 27.2.1's libxpc, and may be elsewhere in another's.
// The tokens of the two streams something publishes are that publisher's and differ each time.
#include <stdio.h>
#include <unistd.h>
#include <xpc/xpc.h>
#include <dlfcn.h>
typedef int (*routine_fn)(uint64_t subsystem, uint64_t routine, xpc_object_t request, xpc_object_t *reply, uint64_t, uint64_t);
// The routine libxpc's xpc_set_event calls, which takes the subsystem (4) first: 0x1c past
// _xpc_domain_routine, which calls it with subsystem 3, in macOS 27.2's libxpc.
static routine_fn domain_routine(void) { return (routine_fn)((char *)dlsym(RTLD_DEFAULT, "_xpc_domain_routine") + 0x1c); }
extern xpc_object_t xpc_copy_event(const char *stream, const char *name);
static void set(const char *stream, const char *name, xpc_object_t descriptor) {
	xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_string(d, "stream", stream);
	xpc_dictionary_set_string(d, "name", name);
	xpc_dictionary_set_uint64(d, "flags", 0);
	if (descriptor) xpc_dictionary_set_value(d, "descriptor", descriptor);
	xpc_object_t reply = NULL;
	int r = domain_routine()(4, 400, d, &reply, 0, 0);
	char *s = reply ? xpc_copy_description(reply) : NULL;
	printf("set %s/%s %s: %d, reply %s\n", stream, name, descriptor ? "with an event" : "with none", r, s ? s : "(none)");
	xpc_object_t e = xpc_copy_event(stream, name);
	char *es = e ? xpc_copy_description(e) : NULL;
	printf("  then xpc_copy_event: %s\n", es ? es : "no event");
}
int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	printf("pid %d ppid %d\n", getpid(), getppid());
	xpc_object_t n = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_string(n, "Notification", "com.example.ipswrun.probe");
	set("com.apple.notifyd.matching", "com.example.ipswrun.probe", n);
	set("com.apple.notifyd.matching", "com.example.ipswrun.probe", NULL);
	xpc_object_t a = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_uint64(a, "_SequenceNumber", 1);
	xpc_dictionary_set_bool(a, "PostInstall", true);
	set("com.apple.xpc.activity", "com.example.ipswrun.postinstall", a);
	set("com.apple.xpc.activity", "com.example.ipswrun.postinstall", NULL);
	set("a.stream.there.is.not", "com.example.ipswrun.probe", n);
	return 0;
}
