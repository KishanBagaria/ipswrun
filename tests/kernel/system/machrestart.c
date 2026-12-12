// Guest only. Hold the bootstrap send right across the server's exit.
// A new XPC connection must get a reply from a different process.
#include <TargetConditionals.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <xpc/xpc.h>

extern kern_return_t bootstrap_look_up(mach_port_t, const char *, mach_port_t *);

// Compare against the initial count so the probe also runs with an
// explicitly prewarmed service. The iOS SDK omits libproc.h.
extern int proc_listpids(uint32_t, uint32_t, void *, int);
extern int proc_name(int, void *, uint32_t);
static int providers(void) {
	pid_t pids[1024];
	int bytes = proc_listpids(1, 0, pids, sizeof pids); // PROC_ALL_PIDS
	if (bytes <= 0 || bytes >= sizeof pids) return -1;
	int count = 0;
	for (int i = 0; i < bytes / (int)sizeof(pid_t); i++) {
		char name[64] = "";
		if (pids[i] > 0 && proc_name(pids[i], name, sizeof name) > 0 && !strcmp(name, "cfprefsd")) count++;
	}
	return count;
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only")) return 1;
	const char *name = TARGET_OS_IPHONE ? "com.apple.cfprefsd.daemon" : "com.apple.cfprefsd.agent";
	// The iOS SDK does not expose these two libxpc functions to apps.
	xpc_connection_t (*service)(const char *, dispatch_queue_t, uint64_t) =
	    dlsym(RTLD_DEFAULT, "xpc_connection_create_mach_service");
	pid_t (*peer)(xpc_connection_t) = dlsym(RTLD_DEFAULT, "xpc_connection_get_pid");
	if (!service || !peer) return 2;
	mach_port_t original = MACH_PORT_NULL;
	pid_t first = 0;
	for (int i = 0; i < 2; i++) {
		int before = providers();
		if (before < 0) return 7;
		mach_port_t port;
		if (bootstrap_look_up(bootstrap_port, name, &port)) return 3;
		if (i && port != original) return 4;
		original = port;
		usleep(100000);
		if (providers() != before) return 8;
		xpc_connection_t c = service(name, NULL, 0);
		xpc_connection_set_event_handler(c, ^(xpc_object_t e) {});
		xpc_connection_resume(c);
		xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
		xpc_dictionary_set_string(m, "probe", "x");
		xpc_object_t reply = xpc_connection_send_message_with_reply_sync(c, m);
		pid_t pid = peer(c);
		if (pid <= 1 || pid == getpid() || pid == first || xpc_get_type(reply) != XPC_TYPE_DICTIONARY) return 5;
		if (providers() < 1) return 9;
		xpc_connection_cancel(c);
		if (!i) {
			first = pid;
			if (kill(pid, SIGKILL)) return 6;
			usleep(200000);
		}
	}
	puts("lookup stayed idle, first message answered, same Mach port after restart");
	return 0;
}
