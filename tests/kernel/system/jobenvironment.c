// Guest only. Read the launchd settings passed to the restore's DumpPanic
// at startup. The two platforms have different jetsam allocator settings.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

extern int proc_listpids(uint32_t, uint32_t, void *, int);
extern int proc_name(int, void *, uint32_t);

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only")) return 1;
	pid_t pids[1024];
	int bytes = proc_listpids(1, 0, pids, sizeof pids);
	if (bytes <= 0 || bytes >= (int)sizeof pids) return 2;
	for (int i = 0; i < bytes / (int)sizeof *pids; i++) {
		char name[64] = "";
		if (pids[i] <= 1 || pids[i] == getpid()) continue;
		if (proc_name(pids[i], name, sizeof name) <= 0 || strcmp(name, "DumpPanic")) continue;
		int mib[] = {CTL_KERN, KERN_PROCARGS2, pids[i]};
		char block[65536];
		size_t size = sizeof block;
		if (sysctl(mib, 3, block, &size, NULL, 0) || size <= sizeof(int)) return 3;
		int nargs;
		memcpy(&nargs, block, sizeof nargs);
		char *end = block + size, *at = block + sizeof nargs;
		// Skip the executable path, padding and argument strings.
		while (at < end && *at) at++;
		while (at < end && !*at) at++;
		for (; at < end && *at; ) {
			char *zero = memchr(at, 0, end - at);
			if (!zero) return 4;
			if (nargs > 0) nargs--;
			else if (!strncmp(at, "XPC_SERVICE_NAME=", 17) || !strncmp(at, "OSLogRateLimit=", 15) ||
			         !strncmp(at, "MallocSpaceEfficient=", 21)) puts(at);
			at = zero + 1;
		}
		return 0;
	}
	return 5;
}
