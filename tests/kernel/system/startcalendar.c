// Guest only. Both releases schedule USB-C telemetry at noon.
#include <time.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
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
		if (proc_name(pids[i], name, sizeof name) > 0 && !strcmp(name, "usbctelemetryd")) {
			*pid = pids[i];
			found++;
		}
	}
	return found;
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only")) return 1;
	time_t now = time(NULL);
	struct tm t;
	if (!localtime_r(&now, &t)) return 2;
	t.tm_isdst = -1;
	t.tm_hour = 12;
	t.tm_min = t.tm_sec = 0;
	if (mktime(&t) <= now) t.tm_mday++;
	t.tm_isdst = -1;
	time_t noon = mktime(&t);
	if (noon <= now || noon - now > 90000) return 3;
	pid_t pid = 0;
	if (count(&pid) != 0) return 4;
	if (noon - now > 3 && (sleep(noon - now - 3) || count(&pid))) return 5;
	// A short-lived job may have exited by the next whole second.
	int n = count(&pid);
	for (int i = 0; !n && i < 500; i++) {
		usleep(10000);
		n = count(&pid);
	}
	if (n == 1 && time(NULL) < noon) return 6;
	// End the guest job before teardown runs unrelated daemon initialization.
	if (n == 1 && kill(pid, SIGKILL)) return 9;
	printf("usbctelemetryd after noon: %d\n", n);
	return n == 1 ? 0 : 8;
}
