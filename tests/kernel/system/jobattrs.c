// What launchd says of a job it started (the routine a program that manages processes asks of
// a process by its number): of cfprefsd, the user's agent and the system's daemon, each found by
// a connection to its service; and of what is no job.
//
//   ipswrun --on-demand 'com.apple.cfprefsd.*' latest tests/kernel/system/jobattrs.c
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <xpc/xpc.h>

// libxpc's own, which no SDK has headers for.
typedef struct _xpc_pipe_s *xpc_pipe_t;
xpc_pipe_t xpc_pipe_create_from_port(mach_port_t port, uint64_t flags);
int _xpc_pipe_interface_routine(xpc_pipe_t pipe, uint64_t routine, xpc_object_t message, xpc_object_t *reply, uint64_t flags);

// said prints a dictionary's values by the order of their names, and the process's own number
// as that and no number.
static void said(xpc_object_t attrs, pid_t whose, const char *indent) {
	size_t count = xpc_dictionary_get_count(attrs);
	const char **names = calloc(count, sizeof *names);
	__block size_t n = 0;
	xpc_dictionary_apply(attrs, ^bool(const char *key, xpc_object_t value) {
		names[n++] = key;
		return true;
	});
	qsort_b(names, count, sizeof *names, ^int(const void *a, const void *b) {
		return strcmp(*(const char **)a, *(const char **)b);
	});
	for (size_t i = 0; i < count; i++) {
		xpc_object_t value = xpc_dictionary_get_value(attrs, names[i]);
		xpc_type_t type = xpc_get_type(value);
		printf("%s%s: ", indent, names[i]);
		if (type == XPC_TYPE_INT64 && xpc_int64_get_value(value) == whose) {
			printf("the process's own number\n");
		} else if (type == XPC_TYPE_INT64) {
			printf("%lld\n", xpc_int64_get_value(value));
		} else if (type == XPC_TYPE_UINT64) {
			printf("%llu (unsigned)\n", xpc_uint64_get_value(value));
		} else if (type == XPC_TYPE_BOOL) {
			printf("%s\n", xpc_bool_get_value(value) ? "true" : "false");
		} else if (type == XPC_TYPE_STRING) {
			printf("\"%s\"\n", xpc_string_get_string_ptr(value));
		} else if (type == XPC_TYPE_ARRAY) {
			printf("%zu\n", xpc_array_get_count(value));
			xpc_array_apply(value, ^bool(size_t at, xpc_object_t each) {
				if (xpc_get_type(each) == XPC_TYPE_DICTIONARY) {
					said(each, whose, "      ");
				}
				return true;
			});
		} else {
			printf("of another kind\n");
		}
	}
	free(names);
}

static void asked(xpc_pipe_t launchd, const char *what, xpc_object_t message, pid_t whose) {
	xpc_object_t reply = NULL;
	int r = _xpc_pipe_interface_routine(launchd, 712, message, &reply, 0);
	xpc_object_t attrs = reply ? xpc_dictionary_get_value(reply, "attrs") : NULL;
	if (!attrs) {
		printf("%s: %d, error %lld\n", what, r, reply ? xpc_dictionary_get_int64(reply, "error") : -1);
		return;
	}
	printf("%s: %d\n", what, r);
	said(attrs, whose, "   ");
}

static void job(xpc_pipe_t launchd, const char *service, uint64_t flags) {
	xpc_connection_t c = xpc_connection_create_mach_service(service, NULL, flags);
	xpc_connection_set_event_handler(c, ^(xpc_object_t event) {});
	xpc_connection_resume(c);
	xpc_object_t probe = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_string(probe, "probe", "x");
	xpc_object_t answer = xpc_connection_send_message_with_reply_sync(c, probe);
	pid_t pid = xpc_connection_get_pid(c);
	printf("%s: %s, its process %s\n", service, xpc_get_type(answer) == XPC_TYPE_ERROR ? "an error" : "answered", pid > 0 ? "known" : "not known");
	if (pid <= 0) {
		return;
	}
	xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_int64(message, "pid", pid);
	asked(launchd, "  what launchd says of it", message, pid);
}

int main(void) {
	xpc_pipe_t launchd = xpc_pipe_create_from_port(bootstrap_port, 0);
	job(launchd, "com.apple.cfprefsd.agent", 0);
	job(launchd, "com.apple.cfprefsd.daemon", XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
	xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_int64(message, "pid", getpid());
	asked(launchd, "of this process, which launchd did not start", message, getpid());
	asked(launchd, "of no process said", xpc_dictionary_create(NULL, NULL, 0), 0);
	return 0;
}
