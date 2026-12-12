// ledger_instantiate assigns IDs in allocation order, including kernel_task
// and launchd. Other kernel ledger allocations also consume IDs on hardware.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

struct info { char name[32]; int64_t id, count; };

int main(void) {
	int pids[] = {0, 1, getpid()};
	int64_t last = 0, count = 0;
	for (int i = 0; i < 3; i++) {
		struct info a = {0}, b = {0};
		if (syscall(373, 0, pids[i], &a, NULL) || syscall(373, 0, pids[i], &b, NULL)) return 1;
		if (strcmp(a.name, "Per-task ledger") || memcmp(&a, &b, sizeof a)) return 2;
		if (a.id <= last || a.count <= 0 || (i && a.count != count)) return 3;
		last = a.id;
		count = a.count;
		if (syscall(373, 0, pids[i], NULL, NULL) != -1 || errno != EFAULT) return 4;
		puts(a.name);
	}
	return 0;
}
