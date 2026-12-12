// Follow the caller's resident anonymous pages between the internal
// and reusable ledgers, including reads and writes without MADV_FREE_REUSE.
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

struct entry {
	int64_t balance, credit, debit, limit, period, last;
};
struct entry_v2 {
	struct entry base;
	int64_t peak, reserved[4];
};
struct sample {
	struct entry_v2 internal, reusable;
};

static int sample(struct sample *s) {
	struct entry v1[9];
	struct entry_v2 v2[9];
	task_vm_info_data_t vm;
	mach_msg_type_number_t count = TASK_VM_INFO_REV0_COUNT;
	if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vm, &count)) return 1;
	int n = 9;
	if (syscall(373, 1, getpid(), v1, &n) || n != 9) return 1;
	if (syscall(373, 4, getpid(), v2, &n) || n != 9) return 1;
	for (int i = 7; i <= 8; i++) {
		struct entry a = v1[i], b = v2[i].base;
		if (a.balance != b.balance || a.credit != b.credit || a.debit != b.debit ||
		    a.balance != a.credit - a.debit || a.limit != INT64_MAX || b.limit != INT64_MAX ||
		    a.period || b.period || v2[i].peak < b.balance) return 1;
	}
	if (vm.reusable != v2[7].base.balance || vm.reusable_peak != v2[7].peak ||
	    vm.compressed != v2[8].base.balance || vm.compressed_peak != v2[8].peak ||
	    vm.compressed_lifetime != v2[8].base.credit) return 1;
	s->internal = v2[5];
	s->reusable = v2[7];
	return 0;
}

int main(void) {
	size_t pg = getpagesize(), len = 4 * pg;
	struct sample s[10] = {0}, fresh = {0};
	for (int pass = 0; pass < 2; pass++) {
		volatile char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
		if (p == MAP_FAILED) return 1;
		if (sample(&fresh) || madvise((void *)p, len, MADV_FREE_REUSABLE) || sample(&s[0])) return 2;
		for (size_t i = 0; i < len; i += pg) p[i] = 1;
		if (sample(&s[1])) return 3;
		// Leave room for a new reusable peak in the measured pass.
		size_t advised = pass ? len : 2 * pg;
		if (madvise((void *)p, advised, MADV_FREE_REUSABLE) || sample(&s[2])) return 4;
		if (madvise((void *)p, advised, MADV_FREE_REUSABLE) || sample(&s[3])) return 5;
		(void)p[0];
		if (sample(&s[4])) return 6;
		p[0] = 2;
		if (sample(&s[5])) return 7;
		if (madvise((void *)(p + pg), pg, MADV_FREE_REUSE) || sample(&s[6])) return 8;
		if (madvise((void *)(p + pg), pg, MADV_FREE_REUSE) || sample(&s[7])) return 9;
		if (munmap((void *)(p + 2 * pg), 2 * pg) || sample(&s[8])) return 10;
		if (munmap((void *)p, 2 * pg) || sample(&s[9])) return 11;
	}
	printf("untouched reusable +%lld -%lld\n", s[0].reusable.base.credit - fresh.reusable.base.credit,
	    s[0].reusable.base.debit - fresh.reusable.base.debit);
	const char *step[] = {"populate", "reusable", "repeat", "read", "write", "reuse", "repeat", "unmap tail", "unmap head"};
	for (int i = 0; i < 9; i++) {
		struct entry_v2 a = s[i].reusable, b = s[i + 1].reusable;
		struct entry x = s[i].internal.base, y = s[i + 1].internal.base;
		int64_t peak = a.peak > b.base.balance ? a.peak : b.base.balance;
		printf("%s internal +%lld -%lld reusable +%lld -%lld peak %d\n", step[i],
		    y.credit - x.credit, y.debit - x.debit, b.base.credit - a.base.credit,
		    b.base.debit - a.base.debit, b.peak == peak);
	}
	return 0;
}
