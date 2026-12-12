// Logging to the system's log, which the release's own logd keeps (under ipswrun started when
// it is first asked for, with a data volume to keep its files on). It prints the same natively
// on a Mac as under ipswrun.
#include <os/log.h>
#include <os/signpost.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

// The iOS SDK omits libproc.h. Printing "logged" alone also succeeds
// when the logging library has no daemon to receive its messages.
extern int proc_listpids(uint32_t, uint32_t, void *, int);
extern int proc_pidpath(int, void *, uint32_t);

static int has_logd(void) {
	pid_t pids[4096];
	int bytes = proc_listpids(1, 0, pids, sizeof pids); // PROC_ALL_PIDS
	for (int i = 0; i < bytes / (int)sizeof(pid_t); i++) {
		char path[4096];
		if (pids[i] <= 0 || proc_pidpath(pids[i], path, sizeof path) <= 0) continue;
		const char *leaf = strrchr(path, '/');
		if (leaf && !strcmp(leaf, "/logd")) return 1;
	}
	return 0;
}

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	os_log_t log = os_log_create("run.ipsw.example", "oslog");
	printf("a log of its own; logged at all: %d, errors: %d, faults: %d\n", os_log_type_enabled(log, OS_LOG_TYPE_DEFAULT), os_log_type_enabled(log, OS_LOG_TYPE_ERROR),
	       os_log_type_enabled(log, OS_LOG_TYPE_FAULT));
	os_log(log, "a message, with a number %d and a string %{public}s", 42, "in the open");
	os_log_info(log, "for information");
	os_log_error(log, "an error: %{public}s", "something went wrong");
	os_log_fault(log, "a fault: %{private}s", "not for everyone");
	os_log(OS_LOG_DEFAULT, "to the log everyone has");
	os_signpost_id_t id = os_signpost_id_generate(log);
	os_signpost_interval_begin(log, id, "work");
	os_signpost_interval_end(log, id, "work");
	usleep(200000); // logd takes what was logged in its own time
	if (!has_logd()) return 1;
	printf("logged\n");
	return 0;
}
