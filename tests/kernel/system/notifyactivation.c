// Guest only. Post a notification named in the release's LaunchEvents
// and observe the subscriber without looking up any of its services.
#include <notify.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

// The iOS SDK omits libproc.h.
extern int proc_listpids(uint32_t, uint32_t, void *, int);
extern int proc_name(int, void *, uint32_t);

static int subscriber(const char *process) {
	pid_t pids[1024];
	int bytes = proc_listpids(1, 0, pids, sizeof pids); // PROC_ALL_PIDS
	if (bytes <= 0 || bytes >= (int)sizeof pids) return -1;
	for (int i = 0; i < bytes / (int)sizeof(pid_t); i++) {
		char name[64] = "";
		if (pids[i] > 1 && proc_name(pids[i], name, sizeof name) > 0 && !strcmp(name, process))
			return pids[i];
	}
	return 0;
}

int main(int argc, char **argv) {
	if (argc != 4 || strcmp(argv[1], "--guest-only") || !*argv[2] || !*argv[3]) return 1;
	const char *notification = argv[2], *process = argv[3];
	if (subscriber(process) != 0) return 2;
	// notifyd may still be obtaining its subscriptions on the first post.
	for (int i = 0; i < 50; i++) {
		if (notify_post(notification) != NOTIFY_STATUS_OK) return 3;
		usleep(100000);
		int pid = subscriber(process);
		if (pid < 0) return 4;
		if (pid > 0) {
			printf("%s started after posting %s\n", process, notification);
			return 0;
		}
	}
	return 5;
}
