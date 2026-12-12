// Guest only. A successful SubmitJob starts a process in the caller's domain.
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <xpc/xpc.h>

typedef struct _xpc_pipe_s *xpc_pipe_t;
xpc_pipe_t xpc_pipe_create_from_port(mach_port_t port, uint64_t flags);
int _xpc_pipe_interface_routine(xpc_pipe_t pipe, uint64_t routine, xpc_object_t message, xpc_object_t *reply, uint64_t flags);

static const char label[] = "info.ipswrun.legacysubmit";
static xpc_pipe_t launchd;
static const uint64_t second = 1000000000;

static xpc_object_t ask(const char *key, xpc_object_t value, xpc_type_t type) {
	xpc_object_t msg = xpc_dictionary_create_empty(), req = xpc_dictionary_create_empty(), reply = NULL;
	xpc_dictionary_set_uint64(msg, "type", 7);
	xpc_dictionary_set_uint64(msg, "handle", 0);
	xpc_dictionary_set_value(req, key, value);
	xpc_dictionary_set_value(msg, "request", req);
	int rc = _xpc_pipe_interface_routine(launchd, 100, msg, &reply, 0);
	xpc_release(req);
	xpc_release(msg);
	xpc_object_t response = reply ? xpc_dictionary_get_value(reply, "response") : NULL;
	if (rc || !response || (type && xpc_get_type(response) != type)) {
		printf("%s unexpected reply, rc %d\n", key, rc);
		exit(2);
	}
	xpc_retain(response);
	xpc_release(reply);
	return response;
}

static void status(const char *what, const char *key, xpc_object_t value, uint64_t expected) {
	xpc_object_t response = ask(key, value, XPC_TYPE_UINT64);
	uint64_t code = xpc_uint64_get_value(response);
	xpc_release(response);
	printf("%s %llu\n", what, code);
	if (code != expected) exit(3);
}

static int64_t lookup(xpc_object_t name) {
	xpc_object_t job = ask("GetJob", name, XPC_TYPE_DICTIONARY);
	xpc_object_t args = xpc_dictionary_get_array(job, "ProgramArguments");
	xpc_object_t demand = xpc_dictionary_get_value(job, "OnDemand");
	xpc_object_t last = xpc_dictionary_get_value(job, "LastExitStatus");
	const char *program = xpc_dictionary_get_string(job, "Program");
	const char *session = xpc_dictionary_get_string(job, "LimitLoadToSessionType");
	const char *got = xpc_dictionary_get_string(job, "Label");
	int64_t pid = xpc_dictionary_get_int64(job, "PID");
	if (!args || xpc_array_get_count(args) != 2 || !xpc_array_get_string(args, 0) || !xpc_array_get_string(args, 1) ||
	    !demand || xpc_get_type(demand) != XPC_TYPE_BOOL || !last || xpc_get_type(last) != XPC_TYPE_INT64 ||
	    !program || !session || !got || strcmp(got, label) || pid <= 0) exit(4);
	printf("GetJob %zu fields %s PID positive %s program %s arguments [%s, %s] OnDemand %d LastExitStatus %lld\n",
	       xpc_dictionary_get_count(job), got, session, program, xpc_array_get_string(args, 0),
	       xpc_array_get_string(args, 1), xpc_bool_get_value(demand), xpc_int64_get_value(last));
	xpc_release(job);
	return pid;
}

// The job remains registered between runs. A missing PID is different
// from a missing job, which returns an unsigned error code.
static int64_t poll_job(xpc_object_t name) {
	if (usleep(250000)) exit(7);
	xpc_object_t job = ask("GetJob", name, XPC_TYPE_DICTIONARY);
	xpc_object_t last = xpc_dictionary_get_value(job, "LastExitStatus");
	xpc_object_t pid = xpc_dictionary_get_value(job, "PID");
	if (!last || xpc_get_type(last) != XPC_TYPE_INT64 || xpc_int64_get_value(last) != 0) exit(8);
	if (pid && (xpc_get_type(pid) != XPC_TYPE_INT64 || xpc_int64_get_value(pid) <= 0)) exit(11);
	int64_t current = pid ? xpc_int64_get_value(pid) : 0;
	xpc_release(job);
	return current;
}

static void wait_for_gap(xpc_object_t name, int64_t original, uint64_t start) {
	for (;;) {
		int64_t current = poll_job(name);
		uint64_t elapsed = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start;
		if (elapsed > 12 * second) exit(9);
		if (!current) {
			if (elapsed < 5 * second) exit(10);
			printf("between runs PID absent LastExitStatus 0\n");
			return;
		}
		if (current != original) exit(12);
	}
}

static void restart(xpc_object_t name, xpc_object_t submission, int64_t original, uint64_t start) {
	wait_for_gap(name, original, start);
	status("repeat between runs", "SubmitJob", submission, 0);
	for (;;) {
		int64_t current = poll_job(name);
		uint64_t elapsed = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start;
		if (elapsed > 12 * second) exit(9);
		if (current) {
			if (current == original || elapsed < 10 * second) exit(13);
			printf("restart within 10-12 seconds new PID LastExitStatus 0\n");
			return;
		}
	}
}

static void remove_running(xpc_object_t name) {
	status("remove running", "RemoveJob", name, 36);
	uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
	while (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start < 12 * second) {
		if (usleep(250000)) exit(7);
		xpc_object_t response = ask("GetJob", name, NULL);
		if (xpc_get_type(response) == XPC_TYPE_UINT64) {
			if (xpc_uint64_get_value(response) != 3) exit(14);
			xpc_release(response);
			printf("after running removal GetJob 3\n");
			return;
		}
		if (xpc_get_type(response) != XPC_TYPE_DICTIONARY) exit(15);
		xpc_release(response);
	}
	exit(16);
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only")) return 1;
	launchd = xpc_pipe_create_from_port(bootstrap_port, 0);
	if (!launchd) return 1;
	xpc_object_t empty = xpc_string_create(""), job = xpc_dictionary_create_empty(), name = xpc_string_create(label);
	status("empty string", "SubmitJob", empty, 22);
	xpc_release(empty);
	status("empty dictionary", "SubmitJob", job, 110);
	xpc_dictionary_set_value(job, "Label", name);
	status("label only", "SubmitJob", job, 111);
	xpc_object_t args = xpc_array_create_empty();
	xpc_object_t array = ask("SubmitJob", args, XPC_TYPE_ARRAY);
	printf("empty array %zu\n", xpc_array_get_count(array));
	if (xpc_array_get_count(array) != 0) return 5;
	xpc_release(array);
	status("before submission", "GetJob", name, 3);
	status("remove unknown", "RemoveJob", name, 3);

	xpc_array_set_string(args, XPC_ARRAY_APPEND, "/bin/sleep");
	xpc_array_set_string(args, XPC_ARRAY_APPEND, "5");
	xpc_dictionary_set_value(job, "ProgramArguments", args);
	xpc_dictionary_set_bool(job, "OnDemand", false);
	xpc_dictionary_set_bool(job, "HopefullyExitsLast", true);
	uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
	status("submit", "SubmitJob", job, 0);
	int64_t pid = lookup(name);
	status("repeat", "SubmitJob", job, 0);
	int same = lookup(name) == pid;
	printf("same PID %d\n", same);
	if (!same) return 6;
	restart(name, job, pid, start);
	remove_running(name);

	start = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
	status("resubmit", "SubmitJob", job, 0);
	wait_for_gap(name, lookup(name), start);
	status("remove between runs", "RemoveJob", name, 0);
	status("after removal", "GetJob", name, 3);
	status("remove again", "RemoveJob", name, 3);
	// Pass the original throttle deadline to catch a stray scheduled restart.
	while (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start < 12 * second) {
		if (usleep(500000)) return 7;
	}
	status("after restart deadline", "GetJob", name, 3);
	xpc_release(name);
	xpc_release(args);
	xpc_release(job);
	return 0;
}
