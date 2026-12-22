// An agent whose plist says MultipleInstances, connected to by instances (xpc_connection_set_instance):
// launchd starts a process of it for each instance, as the user, and the same one serves an
// instance named again. The agent is the release's neagent; its processes are counted by their
// path, those there before left out, and each new one is ended with SIGKILL at the end. The
// instances are made up anew each time, as launchd holds back the start of one that was killed.
#include <libproc.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <uuid/uuid.h>
#include <xpc/xpc.h>

extern void xpc_connection_set_instance(xpc_connection_t, uuid_t);

static const char *service = "com.apple.neagent", *program = "/usr/libexec/neagent";
static pid_t before[256], now[256];
static int nbefore, nnow, owned = 1;

static void connect_to(uuid_t id) {
	xpc_connection_t c = xpc_connection_create_mach_service(service, NULL, 0);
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

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	uuid_t ids[4];
	uuid_generate_random(ids[0]);
	uuid_generate_random(ids[1]);
	uuid_copy(ids[2], ids[0]);
	uuid_generate_random(ids[3]);
	const char *said[] = {"instance 1", "instance 2", "instance 1 again", "instance 3"};
	nbefore = list(before);
	int count = 0;
	for (int i = 0; i < 4; i++) {
		connect_to(ids[i]);
		count = started(count);
		printf("after %s: %d process(es) of the agent\n", said[i], count);
	}
	printf("each the user's own: %d\n", owned);
	for (int i = 0; i < nnow; i++) {
		int old = 0;
		for (int j = 0; j < nbefore; j++) old = old || now[i] == before[j];
		if (!old) kill(now[i], SIGKILL);
	}
	return 0;
}
