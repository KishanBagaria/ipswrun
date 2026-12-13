// Guest only. SubmitJob registers a job in the caller's domain.
#include <mach/mach.h>
#include <mach-o/dyld.h>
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

// A submitted user job can read its own attributes. Even the submitter
// gets error 144, measured before and after the first restart.
static void attributes(int64_t pid) {
	xpc_object_t msg = xpc_dictionary_create_empty(), reply = NULL;
	xpc_dictionary_set_int64(msg, "pid", pid);
	int rc = _xpc_pipe_interface_routine(launchd, 712, msg, &reply, 0);
	if (rc || !reply || xpc_dictionary_get_value(reply, "attrs") ||
	    xpc_dictionary_get_int64(reply, "error") != 144) exit(17);
	printf("submitter attributes error 144\n");
	xpc_release(msg);
	xpc_release(reply);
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
			attributes(current);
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

static void check_on_demand(xpc_object_t name, xpc_object_t args) {
	xpc_object_t job = xpc_dictionary_create_empty();
	xpc_dictionary_set_value(job, "Label", name);
	xpc_dictionary_set_value(job, "ProgramArguments", args);
	status("submit idle", "SubmitJob", job, 0);
	xpc_object_t info = ask("GetJob", name, XPC_TYPE_DICTIONARY);
	xpc_object_t last = xpc_dictionary_get_value(info, "LastExitStatus");
	if (!xpc_dictionary_get_bool(info, "OnDemand") || xpc_dictionary_get_value(info, "PID") ||
	    !last || xpc_get_type(last) != XPC_TYPE_INT64 || xpc_int64_get_value(last)) exit(38);
	xpc_release(info);
	status("stop idle", "StopJob", name, 37);
	status("start idle", "StartJob", name, 0);
	int64_t pid = lookup(name);
	status("repeat start", "StartJob", name, 0);
	if (lookup(name) != pid) exit(39);
	status("stop running", "StopJob", name, 0);
	for (int i = 0; ; i++) {
		if (i == 12 || usleep(250000)) exit(40);
		info = ask("GetJob", name, XPC_TYPE_DICTIONARY);
		int running = xpc_dictionary_get_value(info, "PID") != NULL;
		if (!running && xpc_dictionary_get_int64(info, "LastExitStatus") != 15) exit(41);
		xpc_release(info);
		if (!running) break;
	}
	status("remove stopped", "RemoveJob", name, 0);

	xpc_dictionary_set_bool(job, "OnDemand", true);
	xpc_dictionary_set_bool(job, "RunAtLoad", true);
	uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
	status("submit run at load", "SubmitJob", job, 0);
	wait_for_gap(name, lookup(name), start);
	do {
		if (poll_job(name)) exit(42);
	} while (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start < 12 * second);
	status("remove after one run", "RemoveJob", name, 0);
	xpc_release(job);
}

// Run this executable as the job. Distinct exit codes let the parent
// verify both generations without relying on a job inheriting stdout.
static int child(void) {
	char path[1024];
	uint32_t size = sizeof path;
	if (_NSGetExecutablePath(path, &size) || strcmp(path, "/emu/guest")) return 35;
	const char *check = getenv("CHECK"), *empty = getenv("EMPTY");
	if (!check || strcmp(check, "alpha=beta") || !empty || *empty || getenv("IPSW_NONSTRING")) return 31;
	const char *flags = getenv("XPC_FLAGS"), *service = getenv("XPC_SERVICE_NAME"), *rate = getenv("OSLogRateLimit");
	if (!flags || strcmp(flags, "0x0") || !service || strcmp(service, label) || !rate || strcmp(rate, "64")) return 21;
	xpc_object_t msg = xpc_dictionary_create_empty(), reply = NULL;
	xpc_dictionary_set_int64(msg, "pid", getpid());
	if (_xpc_pipe_interface_routine(launchd, 712, msg, &reply, 0) || !reply) return 22;
	xpc_object_t attrs = xpc_dictionary_get_dictionary(reply, "attrs");
	if (!attrs || xpc_dictionary_get_count(attrs) != 11 || xpc_dictionary_get_int64(attrs, "XPCExtensionPID") != getpid() ||
	    xpc_dictionary_get_uint64(attrs, "service-type") != 4 || !xpc_dictionary_get_bool(attrs, "keep-alive")) return 23;
	const char *program = xpc_dictionary_get_string(attrs, "program");
	if (!program || strcmp(program, path)) return 24;
	xpc_release(reply);
	xpc_release(msg);
	msg = xpc_dictionary_create_empty();
	xpc_dictionary_set_bool(msg, "get", true);
	xpc_dictionary_set_uint64(msg, "outgsk", 1);
	reply = NULL;
	if (_xpc_pipe_interface_routine(launchd, 301, msg, &reply, 0) || !reply || xpc_dictionary_get_int64(reply, "error") != 22) return 25;
	xpc_release(reply);
	reply = NULL;
	xpc_dictionary_set_bool(msg, "self", true);
	if (_xpc_pipe_interface_routine(launchd, 301, msg, &reply, 0) || !reply) return 26;
	xpc_object_t out = xpc_dictionary_get_value(reply, "out");
	if (!out || xpc_get_type(out) != XPC_TYPE_INT64) return 27;
	int64_t last = xpc_int64_get_value(out);
	xpc_release(reply);
	reply = NULL;
	xpc_dictionary_set_uint64(msg, "outgsk", 10);
	if (_xpc_pipe_interface_routine(launchd, 301, msg, &reply, 0) || !reply ||
	    xpc_dictionary_get_int64(reply, "out") != 1) return 43;
	xpc_release(reply);
	reply = NULL;
	xpc_dictionary_set_uint64(msg, "outgsk", 11);
	if (_xpc_pipe_interface_routine(launchd, 301, msg, &reply, 0) || !reply) return 32;
	xpc_object_t vars = xpc_dictionary_get_dictionary(reply, "out");
	if (!vars || xpc_dictionary_get_count(vars) != 4) return 33;
	const char *keys[] = {"CHECK=alpha", "EMPTY", "OSLogRateLimit", "XPC_SERVICE_NAME"};
	const char *values[] = {"beta", "", "17", label};
	for (int i = 0; i < 4; i++) {
		const char *value = xpc_dictionary_get_string(vars, keys[i]);
		if (!value || strcmp(value, values[i])) return 34;
	}
	xpc_release(reply);
	xpc_release(msg);
	return last == 0 ? 3 : last == (3 << 8) ? 4 : 28;
}

static void check_child(xpc_object_t name, xpc_object_t job) {
	xpc_object_t args = xpc_array_create_empty();
	xpc_dictionary_set_string(job, "Program", "/emu/guest");
	xpc_array_set_string(args, XPC_ARRAY_APPEND, "child-alias");
	xpc_array_set_string(args, XPC_ARRAY_APPEND, "--guest-only-child");
	xpc_dictionary_set_value(job, "ProgramArguments", args);
	xpc_release(args);
	xpc_object_t vars = xpc_dictionary_create_empty();
	xpc_dictionary_set_string(vars, "CHECK", "alpha=beta");
	xpc_dictionary_set_string(vars, "EMPTY", "");
	xpc_dictionary_set_string(vars, "OSLogRateLimit", "17");
	xpc_dictionary_set_string(vars, "XPC_SERVICE_NAME", "ignored");
	xpc_dictionary_set_string(vars, "XPC_FLAGS", "0x1");
	xpc_dictionary_set_int64(vars, "IPSW_NONSTRING", 42);
	xpc_dictionary_set_value(job, "EnvironmentVariables", vars);
	xpc_dictionary_set_int64(job, "ThrottleInterval", 2);
	xpc_dictionary_set_int64(job, "ExitTimeOut", 1);
	uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
	status("submit child", "SubmitJob", job, 0);
	int next = 3;
	while (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start < 4 * second) {
		if (usleep(250000)) exit(7);
		xpc_object_t info = ask("GetJob", name, XPC_TYPE_DICTIONARY);
		const char *program = xpc_dictionary_get_string(info, "Program");
		xpc_object_t reported = xpc_dictionary_get_array(info, "ProgramArguments");
		const char *first = reported ? xpc_array_get_string(reported, 0) : NULL;
		if (!program || strcmp(program, "/emu/guest") || !first || strcmp(first, "child-alias")) exit(36);
		int64_t last = xpc_dictionary_get_int64(info, "LastExitStatus");
		xpc_release(info);
		if (last == ((int64_t)next << 8)) {
			if (next == 4) {
				if (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start < 2 * second) exit(44);
				puts("restart after 2 second throttle, exit timeout 1");
			}
			printf("child checked argv[0], environment, attributes and previous status, exit %d\n", next);
			if (++next == 5) {
				xpc_release(vars);
				status("remove child", "RemoveJob", name, 0);
				return;
			}
			xpc_dictionary_set_string(vars, "CHECK", "changed");
			status("repeat with changed environment", "SubmitJob", job, 0);
		} else if (last != 0 && last != (3 << 8)) {
			printf("unexpected child wait status %lld\n", last);
			exit(29);
		}
	}
	exit(30);
}

int main(int argc, char **argv) {
	if (argc != 2) return 1;
	launchd = xpc_pipe_create_from_port(bootstrap_port, 0);
	if (!launchd) return 1;
	if (!strcmp(argv[1], "--guest-only-child")) return strcmp(argv[0], "child-alias") ? 37 : child();
	if (strcmp(argv[1], "--guest-only")) return 1;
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

	xpc_dictionary_set_bool(job, "OnDemand", false);
	status("no program", "SubmitJob", job, 111);
	xpc_dictionary_set_value(job, "ProgramArguments", args);
	status("empty arguments without program", "SubmitJob", job, 111);
	xpc_array_set_string(args, XPC_ARRAY_APPEND, "/bin/sleep");
	xpc_array_set_string(args, XPC_ARRAY_APPEND, "5");
	// Native launchd ignores an unsigned timer, retaining the ten-second default.
	xpc_dictionary_set_uint64(job, "ThrottleInterval", 2);
	xpc_dictionary_set_bool(job, "HopefullyExitsLast", true);
	uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
	status("submit", "SubmitJob", job, 0);
	int64_t pid = lookup(name);
	attributes(pid);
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
	check_child(name, job);
	check_on_demand(name, args);
	xpc_release(name);
	xpc_release(args);
	xpc_release(job);
	return 0;
}
