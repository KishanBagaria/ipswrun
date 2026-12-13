// Guest only. Count the jobs at startup without messaging any service.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// The iOS SDK omits libproc.h.
extern int proc_listpids(uint32_t, uint32_t, void *, int);
extern int proc_name(int, void *, uint32_t);

int main(int argc, char **argv) {
	if (argc < 3 || strcmp(argv[1], "--guest-only")) return 1;
	int *counts = calloc(argc, sizeof *counts);
	if (!counts) return 2;
	pid_t pids[1024];
	int bytes = proc_listpids(1, 0, pids, sizeof pids); // PROC_ALL_PIDS
	if (bytes <= 0 || bytes >= (int)sizeof pids) return 3;
	for (int i = 0; i < bytes / (int)sizeof *pids; i++) {
		if (pids[i] <= 1 || pids[i] == getpid()) continue;
		char name[64] = "";
		if (proc_name(pids[i], name, sizeof name) <= 0) return 4;
		for (int j = 2; j < argc; j++)
			if (!strcmp(name, argv[j])) counts[j]++;
	}
	int status = 0;
	for (int j = 2; j < argc; j++) {
		printf("%s at startup: %d\n", argv[j], counts[j]);
		if (counts[j] != 1) status = 5;
	}
	free(counts);
	return status;
}
