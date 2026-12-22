// An agent whose plist says MultipleInstances, connected to by instances (xpc_connection_set_instance):
// launchd starts a process of it for each instance, as the user, and the same one serves an
// instance named again. The agent is the release's neagent; its processes are counted by their
// path, those there before left out, and each new one is ended with SIGKILL at the end. A
// connection to the user's domain by its uid reaches the same instances. Then what launchd
// answers a lookup that names an instance, as a connection's asks it (routine 804) and as
// bootstrap_look_up3's (207), in each domain, of the agent, by either name of its (the run names
// only the first), of a daemon with MultipleInstances
// (authhost), of jobs without it and of a name nobody has. A release whose libxpc has no call to
// ask launchd with (macOS 11) says so instead. The
// instances are made up anew each time, as launchd holds back the start of one that was killed.
#include <dlfcn.h>
#include <libproc.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <uuid/uuid.h>
#include <xpc/xpc.h>

extern void xpc_connection_set_instance(xpc_connection_t, uuid_t);
extern void xpc_connection_set_target_uid(xpc_connection_t, uid_t);
typedef struct _xpc_pipe_s *xpc_pipe_t;
xpc_pipe_t xpc_pipe_create_from_port(mach_port_t, uint64_t);
static int (*interface_routine)(xpc_pipe_t, uint64_t, xpc_object_t, xpc_object_t *, uint64_t);
mach_port_t xpc_dictionary_copy_mach_send(xpc_object_t, const char *);

static const char *service = "com.apple.neagent", *program = "/usr/libexec/neagent";
static pid_t before[256], now[256];
static int nbefore, nnow, owned = 1;

static void connect_to(uuid_t id, int by_uid) {
	xpc_connection_t c = xpc_connection_create_mach_service(service, NULL, 0);
	if (by_uid) xpc_connection_set_target_uid(c, getuid());
	xpc_connection_set_instance(c, id);
	xpc_connection_set_event_handler(c, ^(xpc_object_t e) { (void)e; });
	xpc_connection_resume(c);
	xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
	xpc_connection_send_message(c, m);
	xpc_release(m);
}

// list sets out to the processes of the agent's program there are, and says how many.
static int list(pid_t *out) {
	static pid_t pids[8192];
	int n = proc_listallpids(pids, sizeof pids), count = 0;
	for (int i = 0; i < n && count < 256; i++) {
		char path[PROC_PIDPATHINFO_MAXSIZE];
		if (proc_pidpath(pids[i], path, sizeof path) > 0 && !strcmp(path, program)) out[count++] = pids[i];
	}
	return count;
}

// started is how many of the agent's processes there are that were not there before, once that
// number has gone up from was, or two seconds have gone by, and then has stayed for half a second.
static int started(int was) {
	int count = was, waited = 0;
	for (int steady = 0; steady < 5 && waited < 40; waited++) {
		usleep(100000);
		nnow = list(now);
		int fresh = 0;
		for (int i = 0; i < nnow; i++) {
			int old = 0;
			for (int j = 0; j < nbefore; j++) old = old || now[i] == before[j];
			if (!old) {
				fresh++;
				struct proc_bsdinfo info;
				if (proc_pidinfo(now[i], PROC_PIDTBSDINFO, 0, &info, sizeof info) == sizeof info)
					owned = owned && info.pbi_uid == getuid();
			}
		}
		steady = fresh == count ? steady + 1 : 0;
		if (fresh != count && (count == was || fresh != was)) count = fresh;
		if (count == was && waited < 20) steady = 0;
	}
	return count;
}

enum { system_domain = 1, by_uid = 2, own_domain = 7 };

// look_up is launchd's answer to a lookup of a name's instance, and the port it gives, or 0.
static mach_port_t look_up(int routine, const char *name, uint64_t type, const unsigned char *id, uint64_t flags, long long *error) {
	static xpc_pipe_t pipe;
	if (!pipe) pipe = xpc_pipe_create_from_port(bootstrap_port, 0);
	xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0), r = NULL;
	xpc_dictionary_set_uint64(m, "type", type);
	xpc_dictionary_set_uint64(m, "handle", type == by_uid ? getuid() : 0);
	xpc_dictionary_set_string(m, "name", name);
	xpc_dictionary_set_uint64(m, "flags", flags);
	if (routine == 804) xpc_dictionary_set_uint64(m, "lookup-handle", 0);
	if (id) xpc_dictionary_set_uuid(m, "instance", id);
	*error = -1;
	if (interface_routine(pipe, routine, m, &r, 0) || !r) return 0;
	*error = xpc_dictionary_get_int64(r, "error");
	return xpc_dictionary_copy_mach_send(r, "port");
}

static void lookups(const unsigned char *a, const unsigned char *b) {
	const char *names[] = {service, "com.apple.neagent.lsproxy", "com.apple.security.authhost", "com.apple.cfprefsd.agent", "com.apple.cfprefsd.daemon", "com.example.nowhere"};
	const uint64_t types[] = {own_domain, by_uid, system_domain};
	const char *domains[] = {"own", "by uid", "system"};
	for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
		mach_port_t seen = 0;
		for (int t = 0; t < 3; t++)
			for (int routine = 804; routine >= 207; routine -= 597) {
				long long named, none, plain;
				uint64_t flag = routine == 804 ? 4 : 32;
				mach_port_t p = look_up(routine, names[i], types[t], a, flag, &named);
				int same = p && (!seen || p == seen);
				if (p) seen = p;
				look_up(routine, names[i], types[t], NULL, flag, &none);
				printf("%s, %s domain, routine %d: error %lld%s; with no UUID %lld", names[i], domains[t], routine, named, p ? same ? ", the instance's port" : ", another port" : "", none);
				if (p) {
					mach_port_t other = look_up(routine, names[i], types[t], b, flag, &named);
					mach_port_t job = look_up(routine, names[i], types[t], a, 0, &plain);
					printf("; another instance's is another %d, and the job's own, with no flag, %d", other && other != p, job && job != p && job != other);
				}
				printf("\n");
			}
	}
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	uuid_t ids[6];
	uuid_generate_random(ids[0]);
	uuid_generate_random(ids[1]);
	uuid_copy(ids[2], ids[0]);
	uuid_generate_random(ids[3]);
	uuid_copy(ids[4], ids[1]);
	uuid_generate_random(ids[5]);
	const char *said[] = {"instance 1", "instance 2", "instance 1 again", "instance 3", "instance 2 by uid", "instance 4 by uid"};
	nbefore = list(before);
	int count = 0;
	for (int i = 0; i < 6; i++) {
		connect_to(ids[i], i >= 4);
		count = started(count);
		printf("after %s: %d process(es) of the agent\n", said[i], count);
	}
	printf("each the user's own: %d\n", owned);
	interface_routine = dlsym(RTLD_DEFAULT, "_xpc_pipe_interface_routine");
	if (interface_routine) lookups(ids[0], ids[1]);
	else printf("this release has no _xpc_pipe_interface_routine to look names up with\n");
	for (int i = 0; i < nnow; i++) {
		int old = 0;
		for (int j = 0; j < nbefore; j++) old = old || now[i] == before[j];
		if (!old) kill(now[i], SIGKILL);
	}
	return 0;
}
