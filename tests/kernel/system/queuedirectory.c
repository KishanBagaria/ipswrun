// Guest only. The two releases watch different nsurlsessiond queues.
// Add a hidden empty file without looking up any Mach service.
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

static int count(pid_t *pid) {
	pid_t pids[1024];
	int bytes = proc_listpids(1, 0, pids, sizeof pids);
	if (bytes <= 0 || bytes >= (int)sizeof pids) return -1;
	int found = 0;
	for (int i = 0; i < bytes / (int)sizeof *pids; i++) {
		char name[64] = "";
		if (pids[i] <= 1 || pids[i] == getpid()) continue;
		if (proc_name(pids[i], name, sizeof name) > 0 && !strcmp(name, "nsurlsessiond")) {
			*pid = pids[i];
			found++;
		}
	}
	return found;
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only")) return 1;
	const char *home = getenv("HOME");
	if (!home || chdir(home)) return 2;
	if (mkdir("Library", 0700) && errno != EEXIST) return 3;
	const char *queue = TARGET_OS_IPHONE ? "Library/com.apple.nsurlsessiond-launchd" : "Library/com.apple.nsurlsessiond";
	if ((mkdir(queue, 0700) && errno != EEXIST) || chdir(queue)) return 4;
	pid_t pid = 0;
	if (count(&pid) != 0) return 5;
	int fd = open(".ipswrun-test", O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (fd < 0) return 6;
	close(fd);
	int n = count(&pid);
	for (int i = 0; !n && i < 50; i++) {
		usleep(10000);
		n = count(&pid);
	}
	if (unlink(".ipswrun-test")) return 7;
	// End the guest job before teardown runs unrelated daemon initialization.
	if (n == 1 && kill(pid, SIGKILL)) return 9;
	printf("nsurlsessiond after enqueue: %d\n", n);
	return n == 1 ? 0 : 8;
}
