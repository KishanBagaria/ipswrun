// What launchd says of a coalition (the routine xpc_coalition_copy_info asks, 829): of the
// coalitions of a job it started (notifyd, started by a registration), the pid it started, the
// coalition and the job's label; of the kernel's own and of one there is not, that there is
// none; and of what is asked wrongly, that it is. Run with launchd told of notifyd
// (--on-demand com.apple.system.notification_center).
#include <libproc.h>
#include <mach/mach.h>
#include <notify.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <xpc/xpc.h>

typedef struct _xpc_pipe_s *xpc_pipe_t;
xpc_pipe_t xpc_pipe_create_from_port(mach_port_t port, uint64_t flags);
int _xpc_pipe_interface_routine(xpc_pipe_t pipe, uint64_t routine, xpc_object_t message, xpc_object_t *reply, uint64_t flags);

static xpc_pipe_t launchd;
static pid_t job;
static uint64_t asked;

static void ask(const char *what, xpc_object_t m) {
	xpc_object_t reply = NULL;
	int r = _xpc_pipe_interface_routine(launchd, 829, m, &reply, 0);
	printf("%s: ", what);
	if (r != 0 || reply == NULL) {
		printf("no answer (%d)\n", r);
		return;
	}
	if (xpc_dictionary_get_value(reply, "error") != NULL) {
		printf("error %lld\n", xpc_dictionary_get_int64(reply, "error"));
		return;
	}
	const char *name = xpc_dictionary_get_string(reply, "name"), *bundle = xpc_dictionary_get_string(reply, "bundle_identifier");
	xpc_object_t leader = xpc_dictionary_get_value(reply, "leader-pid"), cid = xpc_dictionary_get_value(reply, "cid");
	printf("%zu things: name %s, bundle_identifier %s, leader-pid %s, cid %s\n", xpc_dictionary_get_count(reply), name ? name : "(none)", bundle ? bundle : "(none)",
		leader == NULL ? "(none)" : xpc_get_type(leader) != XPC_TYPE_INT64 ? "of another type" : xpc_int64_get_value(leader) == job ? "the job's pid" : "another pid",
		cid == NULL ? "(none)" : xpc_get_type(cid) != XPC_TYPE_UINT64 ? "of another type" : xpc_uint64_get_value(cid) == asked ? "the one asked of" : "another");
}

static xpc_object_t request(int typed, uint64_t type, uint64_t handle) {
	xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
	if (typed) xpc_dictionary_set_uint64(m, "type", type);
	xpc_dictionary_set_uint64(m, "handle", handle);
	return m;
}

static xpc_object_t of(uint64_t cid) {
	xpc_object_t m = request(1, 1, 0);
	xpc_dictionary_set_uint64(m, "cid", asked = cid);
	return m;
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	launchd = xpc_pipe_create_from_port(bootstrap_port, 0);
	int token;
	uint64_t state;
	if (notify_register_check("com.example.coalitioninfo", &token) != 0 || notify_get_state(token, &state) != 0) { // starts notifyd
		printf("notifyd does not answer\n");
		return 1;
	}
	static pid_t pids[4096];
	int n = proc_listpids(PROC_ALL_PIDS, 0, pids, sizeof pids) / (int)sizeof(pid_t);
	for (int i = 0; i < n; i++) {
		char path[PROC_PIDPATHINFO_MAXSIZE] = "";
		if (pids[i] > 0 && proc_pidpath(pids[i], path, sizeof path) > 0 && strcmp(path, "/usr/sbin/notifyd") == 0) job = pids[i];
	}
	uint64_t ids[5] = {0};
	int size = job ? proc_pidinfo(job, 20, 0, ids, sizeof ids) : 0; // PROC_PIDCOALITIONINFO
	printf("notifyd: %s, coalitions %s\n", job ? "found" : "not found", size == (int)sizeof ids && ids[0] > 4 && ids[1] == ids[0] + 1 ? "a pair of its own" : "not a pair of its own");
	if (size != (int)sizeof ids) return 1;
	ask("its coalition of what it uses", of(ids[0]));
	ask("its coalition of what is put out of memory together", of(ids[1]));
	ask("the kernel's coalition", of(1));
	ask("coalition 0", of(0));
	ask("a coalition there is not", of(99999999));
	ask("no cid", request(1, 1, 0));
	xpc_object_t m = request(1, 1, 0);
	xpc_dictionary_set_int64(m, "cid", (int64_t)ids[0]);
	ask("a cid that is an int64", m);
	m = request(1, 1, 0);
	xpc_dictionary_set_string(m, "cid", "x");
	ask("a cid that is a string", m);
	m = request(1, 7, 0);
	xpc_dictionary_set_uint64(m, "cid", ids[0]);
	ask("asked of the caller's own domain (type 7)", m);
	m = request(1, 2, getuid());
	xpc_dictionary_set_uint64(m, "cid", ids[0]);
	ask("asked of the user's domain (type 2)", m);
	m = request(0, 0, 0);
	xpc_dictionary_set_uint64(m, "cid", ids[0]);
	ask("asked of no domain", m);
	return 0;
}
