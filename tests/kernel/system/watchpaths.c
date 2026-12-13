// Guest only. Trigger a WatchPaths entry without requesting a service.
#include <TargetConditionals.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern int proc_listpids(uint32_t, uint32_t, void *, int);
extern int proc_name(int, void *, uint32_t);

static const char *job = TARGET_OS_IPHONE ? "bookdatastored" : "symptomsd";

static int count(pid_t *pid) {
	pid_t pids[1024];
	int bytes = proc_listpids(1, 0, pids, sizeof pids);
	if (bytes <= 0 || bytes >= (int)sizeof pids) return -1;
	int found = 0;
	for (int i = 0; i < bytes / (int)sizeof *pids; i++) {
		char name[64] = "";
		if (pids[i] <= 1 || pids[i] == getpid()) continue;
		if (proc_name(pids[i], name, sizeof name) > 0 && !strcmp(name, job)) {
			*pid = pids[i];
			found++;
		}
	}
	return found;
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only")) return 1;
#if TARGET_OS_IPHONE
	if (chdir("/private/var/mobile")) return 2;
	const char *steps[] = {"Library", "Mobile Documents", "iCloud~com~apple~iBooks"};
	for (int i = 0; i < 3; i++) {
		if ((mkdir(steps[i], 0700) && errno != EEXIST) || chdir(steps[i])) return 3;
	}
	const char *path = "Documents";
#else
	const char *path = "/Library/Preferences/com.apple.symptoms.plist";
	if (mkdir("/Library/Preferences", 0755) && errno != EEXIST) return 3;
#endif
	pid_t pid = 0;
	if (count(&pid) != 0) return 5;
#if TARGET_OS_IPHONE
	if (mkdir(path, 0700)) return 6;
#else
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (fd < 0) { perror(path); return 6; }
	close(fd);
#endif
	int n = count(&pid);
	for (int i = 0; !n && i < 50; i++) {
		usleep(10000);
		n = count(&pid);
	}
	if (remove(path)) return 7;
	// End the guest job before teardown runs unrelated daemon initialization.
	if (n == 1 && kill(pid, SIGKILL)) return 9;
	printf("%s after create: %d\n", job, n);
	return n == 1 ? 0 : 8;
}
