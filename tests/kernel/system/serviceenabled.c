// Routine 811 queries a job label, independently of whether it has started.
// The overrides directory reproduces four entries from disabled.plist
// and disabled.501.plist on the Mac where the replies were measured.
// Measured on macOS 27.2.1 with uarphidd and uarppersonalizationd idle.
#include <mach/mach.h>
#include <stdio.h>
#include <unistd.h>
#include <xpc/xpc.h>
#include <TargetConditionals.h>

typedef struct _xpc_pipe_s *xpc_pipe_t;
xpc_pipe_t xpc_pipe_create_from_port(mach_port_t, uint64_t);
int _xpc_pipe_interface_routine(xpc_pipe_t, uint64_t, xpc_object_t, xpc_object_t *, uint64_t);

int main(void) {
	xpc_pipe_t pipe = xpc_pipe_create_from_port(bootstrap_port, 0);
	const char *names[] = {"com.apple.uarphidd", "com.apple.uarpd", "com.apple.uarp.endpoint.control",
	                       "com.example.ipswrun.unknown", "com.apple.ftp-proxy", "com.apple.ftpd",
#if TARGET_OS_OSX
	                       "com.apple.uarppersonalizationd", "com.apple.contactsd", "com.apple.secinitd",
	                       "com.apple.authd", "com.apple.geod", "com.openssh.sshd",
	                       "com.apple.FolderActionsDispatcher", "com.apple.Siri.agent",
#endif
	                       NULL};
	const int types[] = {1,
#if TARGET_OS_OSX
	                     2, 6, 7, 8,
#endif
	                     0};
	for (int i = 0; names[i]; i++) {
		printf("%s", names[i]);
		for (int j = 0; types[j]; j++) {
			int type = types[j];
			printf(" %d:", type);
			for (int k = 0; k < 2; k++) {
				xpc_object_t q = xpc_dictionary_create(NULL, NULL, 0), r = NULL;
				xpc_dictionary_set_uint64(q, "type", type);
				xpc_dictionary_set_uint64(q, "handle", type == 2 || type == 8 ? getuid() : 0);
				xpc_dictionary_set_string(q, "name", names[i]);
				if (k) xpc_dictionary_set_bool(q, "default-enabled", false);
				int rc = _xpc_pipe_interface_routine(pipe, 811, q, &r, 0);
				xpc_release(q);
				if (rc || !r || xpc_dictionary_get_value(r, "error")) return 1;
				xpc_object_t loaded = xpc_dictionary_get_value(r, "loaded");
				xpc_object_t enabled = xpc_dictionary_get_value(r, "enabled");
				if (!loaded || !enabled || xpc_get_type(loaded) != XPC_TYPE_BOOL ||
				    xpc_get_type(enabled) != XPC_TYPE_BOOL) return 2;
				printf("%s%d%d", k ? "/" : "", xpc_bool_get_value(loaded), xpc_bool_get_value(enabled));
				xpc_release(r);
			}
		}
		puts("");
	}
	return 0;
}
