// Compare task footprint credit, debit and peak across private file
// writes and anonymous reuse. Keep the page tables resident throughout.
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

struct entry {
	int64_t balance, credit, debit, limit, period, last;
};
struct entry_v2 {
	struct entry base;
	int64_t peak, reserved[4];
};

static int64_t conclave_limit, footprint_limit;

static int sample(struct entry_v2 *foot) {
	struct entry v1[14];
	struct entry_v2 v2[14];
	task_vm_info_data_t vm;
	mach_msg_type_number_t count = TASK_VM_INFO_REV3_COUNT;
	if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vm, &count)) return 1;
	int n = 14;
	if (syscall(373, 1, getpid(), v1, &n) || n != 14) return 1;
	if (syscall(373, 4, getpid(), v2, &n) || n != 14) return 1;
	for (int i = 9; i <= 13; i++) {
		struct entry a = v1[i], b = v2[i].base;
		if (a.balance != b.balance || a.credit != b.credit || a.debit != b.debit ||
		    a.balance != a.credit - a.debit || a.limit != b.limit || a.period || b.period) return 2;
		if (i <= 11 && (v2[i].peak != -1 || a.debit || a.limit != INT64_MAX)) return 3;
		if (i >= 12 && v2[i].peak < a.balance) return 4;
	}
	if (vm.phys_footprint != v2[13].base.balance || vm.ledger_phys_footprint_peak != v2[13].peak) return 5;
	conclave_limit = v2[12].base.limit;
	footprint_limit = v2[13].base.limit;
	*foot = v2[13];
	return 0;
}

extern int proc_pid_rusage(int, int, rusage_info_t *);

// proc_rlimit_control(FOOTPRINT_INTERVAL_RESET) restarts the interval
// from the current balance without changing the lifetime high-water mark.
static int interval(void) {
	struct rusage_info_v4 r[4];
	size_t len = 8 << 20, pg = getpagesize();
	volatile char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (p == MAP_FAILED) return 15;
	for (int i = 0; i < 4; i++) {
		if (i == 1) for (size_t a = 0; a < len; a += pg) p[a] = 1;
		if (i == 2 && munmap((void *)p, len)) return 16;
		if (i == 3 && syscall(446, getpid(), 4, 1)) return 17;
		if (proc_pid_rusage(getpid(), 4, (rusage_info_t *)&r[i])) return 18;
	}
	printf("grew %d held %d reset %d lifetime %d\n",
	    r[1].ri_phys_footprint >= r[0].ri_phys_footprint + len,
	    r[2].ri_interval_max_phys_footprint >= r[1].ri_phys_footprint,
	    r[3].ri_interval_max_phys_footprint == r[3].ri_phys_footprint &&
	        r[3].ri_interval_max_phys_footprint < r[2].ri_interval_max_phys_footprint,
	    r[3].ri_lifetime_max_phys_footprint == r[2].ri_lifetime_max_phys_footprint);
	return 0;
}

int main(void) {
	char path[1024];
	const char *tmp = getenv("TMPDIR");
	snprintf(path, sizeof path, "%s/footledger.XXXXXX", tmp && *tmp ? tmp : "/tmp");
	int fd = mkstemp(path);
	if (fd < 0 || unlink(path)) return 1;
	size_t pg = getpagesize();
	if (ftruncate(fd, pg) || pwrite(fd, "x", 1, 0) != 1) return 2;
	struct entry_v2 s[9] = {0};
	for (int pass = 0; pass < 2; pass++) {
		size_t len = pass ? 16 * pg : pg;
		int rw = PROT_READ | PROT_WRITE;
		volatile char *p = mmap(NULL, len + 3 * pg, rw, MAP_ANON | MAP_PRIVATE, -1, 0);
		if (p == MAP_FAILED) return 3;
		volatile char *file = mmap((void *)(p + pg), pg, rw, MAP_FIXED | MAP_PRIVATE, fd, 0);
		volatile char *anon = p + 2 * pg;
		if (file == MAP_FAILED || mprotect((void *)(anon + len), pg, PROT_READ)) return 4;
		p[0] = 1;
		(void)anon[len];
		if (sample(&s[0])) return 5;
		for (size_t i = 0; i < len; i += pg) anon[i] = 1;
		if (sample(&s[1])) return 6;
		if (madvise((void *)anon, len, MADV_FREE_REUSABLE) || sample(&s[2])) return 7;
		if (madvise((void *)anon, len, MADV_FREE_REUSE) || sample(&s[3])) return 8;
		(void)file[0];
		if (sample(&s[4])) return 9;
		file[0] = file[0];
		if (sample(&s[5])) return 10;
		file[0] = 2;
		if (sample(&s[6])) return 11;
		if (munmap((void *)file, pg) || sample(&s[7])) return 12;
		if (munmap((void *)anon, len) || sample(&s[8])) return 13;
		if (munmap((void *)p, pg) || munmap((void *)(anon + len), pg)) return 14;
	}
	close(fd);
	printf("limits conclave %lld footprint %lld\n", conclave_limit, footprint_limit);
	const char *step[] = {"anon", "reusable", "reuse", "read", "same", "write", "unmap file", "unmap anon"};
	for (int i = 0; i < 8; i++) {
		struct entry_v2 a = s[i], b = s[i + 1];
		int64_t peak = a.peak > b.base.balance ? a.peak : b.base.balance;
		printf("%s credit %lld debit %lld peak %d\n", step[i],
		    b.base.credit - a.base.credit, b.base.debit - a.base.debit, b.peak == peak);
	}
	return interval();
}
