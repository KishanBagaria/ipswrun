// Guest only. Both restores set a one-day StartInterval on corecaptured.
// Advance the guest clock without looking up any of its services.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern int proc_listpids(uint32_t, uint32_t, void *, int);
extern int proc_name(int, void *, uint32_t);

static int count(void) {
	pid_t pids[1024];
	int bytes = proc_listpids(1, 0, pids, sizeof pids);
	if (bytes <= 0 || bytes >= (int)sizeof pids) return -1;
	int found = 0;
	for (int i = 0; i < bytes / (int)sizeof *pids; i++) {
		char name[64] = "";
		if (pids[i] <= 1 || pids[i] == getpid()) continue;
		if (proc_name(pids[i], name, sizeof name) > 0 && !strcmp(name, "corecaptured")) found++;
	}
	return found;
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only")) return 1;
	if (count() != 0) return 2;
	if (sleep(86395) || count() != 0) return 3;
	if (sleep(5)) return 4;
	int n = count();
	printf("corecaptured after one day: %d\n", n);
	return n == 1 ? 0 : 5;
}
