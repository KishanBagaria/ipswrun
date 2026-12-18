// Guest only. Count the jobs at startup without messaging any service.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// The iOS SDK omits libproc.h and sys/proc_info.h.
extern int proc_listpids(uint32_t, uint32_t, void *, int);
extern int proc_pidinfo(int, int, uint64_t, void *, int);

// short_name is a process's name as its short record has it (PROC_PIDT_SHORTBSDINFO, struct
// proc_bsdshortinfo), which anyone may ask, of root's daemons too: proc_name asks for the full
// record, which is refused (EPERM) of another user's process.
static int short_name(int pid, char *name, size_t size) {
	struct {
		uint32_t pid, ppid, pgid, status;
		char comm[16];
		uint32_t flags, uid, gid, ruid, rgid, svuid, svgid, rfu;
	} info;
	if (proc_pidinfo(pid, 13, 0, &info, sizeof info) != (int)sizeof info) return 0;
	return snprintf(name, size, "%.*s", (int)sizeof info.comm, info.comm);
}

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
		if (short_name(pids[i], name, sizeof name) <= 0) return 4;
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
