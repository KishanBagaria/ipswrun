// Deferred reclamation reports the last sampled byte count through both
// ledger entry formats. Use the calling task's existing malloc ring.
#include <dlfcn.h>
#include <mach/mach.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

enum { capacity = 128 };
static int entries;

static void sample(const char *label, int cmd) {
	int n = entries;
	int64_t data[capacity * 11];
	if (syscall(373, cmd, getpid(), data, &n) || n != entries) exit(2);
	int64_t *v = data + (n - 1) * (cmd == 1 ? 6 : 11);
	if (v[0] != v[1] || v[2] || v[3] != INT64_MAX || v[4] || v[5] <= 0) exit(3);
	if (cmd == 4 && (v[6] != -1 || v[7] || v[8] || v[9] || v[10])) exit(4);
	printf("%s %lld\n", label, v[0]);
}

int main(void) {
	static char out[4096];
	setvbuf(stdout, out, _IOFBF, sizeof out);
	struct { char name[32], group[32], units[32]; } records[capacity];
	int n = capacity;
	if (syscall(373, 2, records, &n, NULL) || n < 1 || n > capacity) return 1;
	for (int i = 0; i < n; i++) {
		if (!strcmp(records[i].name, "est_reclaimable")) entries = i + 1;
	}
	if (!entries) return 1;
	kern_return_t (*query)(task_t, mach_vm_address_t *, mach_vm_size_t *) = dlsym(RTLD_DEFAULT, "mach_vm_deferred_reclamation_buffer_query");
	kern_return_t (*flush)(task_t, uint32_t, uint64_t *, uint64_t *) = dlsym(RTLD_DEFAULT, "mach_vm_deferred_reclamation_buffer_flush");
	kern_return_t (*account)(task_t, uint64_t *, uint64_t *) = dlsym(RTLD_DEFAULT, "mach_vm_reclaim_update_kernel_accounting_trap");
	int (*enter)(void *, mach_vm_address_t, mach_vm_size_t, uint8_t, uint64_t *, bool *) = dlsym(RTLD_DEFAULT, "mach_vm_reclaim_try_enter");
	mach_vm_address_t where = 0;
	mach_vm_size_t size = 0;
	sample("initial", 4);
	if (!query || query(mach_task_self(), &where, &size) || !where) {
		sample("no ring", 1);
		return 0;
	}
	if (!flush || !account || !enter) return 5;
	void *ring = (void *)where;
	uint64_t id = UINT64_MAX, bytes = 0, when = 0;
	size_t pg = getpagesize();
	char *m = mmap(NULL, 3 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (m == MAP_FAILED) return 6;
	bool tell = false;
	if (enter(ring, (mach_vm_address_t)m, pg, 2, &id, &tell)) return 7;
	sample("before accounting", 1);
	if (account(mach_task_self(), &bytes, &when)) return 8;
	sample("sampled", 4);
	sample("repeat", 1);
	id = UINT64_MAX;
	if (enter(ring, (mach_vm_address_t)(m + pg), 2 * pg, 2, &id, &tell)) return 9;
	if (account(mach_task_self(), &bytes, &when)) return 10;
	sample("early accounting", 4);
	if (flush(mach_task_self(), 1, &bytes, &when) || bytes != pg) return 11;
	sample("partial flush", 1);
	if (flush(mach_task_self(), 1, &bytes, &when) || bytes != 2 * pg) return 12;
	sample("empty", 4);
	return 0;
}
