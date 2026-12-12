// A private file page becomes internal on first write, even if the
// byte is unchanged. Query only this process, with both ledger ABIs.
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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
	struct entry_v2 internal, external;
};

static int sample(struct sample *out) {
	struct entry v1[7];
	struct entry_v2 v2[7];
	int n = 7;
	if (syscall(373, 1, getpid(), v1, &n) || n != 7) return 1;
	if (syscall(373, 4, getpid(), v2, &n) || n != 7) return 1;
	for (int i = 5; i <= 6; i++) {
		struct entry a = v1[i], b = v2[i].base;
		if (a.balance != b.balance || a.credit != b.credit || a.debit != b.debit ||
		    a.balance != a.credit - a.debit || a.limit != INT64_MAX || b.limit != INT64_MAX ||
		    a.period || b.period || v2[i].peak < a.balance) return 1;
	}
	out->internal = v2[5];
	out->external = v2[6];
	return 0;
}

static void delta(struct entry_v2 a, struct entry_v2 b) {
	int64_t peak = a.peak > b.base.balance ? a.peak : b.base.balance;
	printf(" credit %lld debit %lld peak %d", b.base.credit - a.base.credit,
	    b.base.debit - a.base.debit, b.peak == peak);
}

int main(void) {
	char path[1024];
	const char *tmp = getenv("TMPDIR");
	snprintf(path, sizeof path, "%s/fileledger.XXXXXX", tmp && *tmp ? tmp : "/tmp");
	int fd = mkstemp(path);
	if (fd < 0 || unlink(path)) return 1;
	size_t pg = getpagesize();
	if (ftruncate(fd, 16 * pg) || pwrite(fd, "x", 1, 0) != 1) return 2;

	// Warm up the code and stack before comparing exact page deltas.
	struct sample s[7] = {0};
	for (int pass = 0; pass < 2; pass++) {
		size_t len = pass ? 16 * pg : pg;
		volatile char *anon = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
		volatile char *file = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
		if (anon == MAP_FAILED || file == MAP_FAILED) return 3;
		if (sample(&s[0])) return 4;
		for (size_t i = 0; i < len; i += pg) anon[i] = 1;
		if (sample(&s[1])) return 5;
		for (size_t i = 0; i < len; i += pg) (void)file[i];
		if (sample(&s[2])) return 6;
		file[0] = file[0];
		if (sample(&s[3])) return 7;
		file[0] = file[0];
		if (sample(&s[4])) return 8;
		if (munmap((void *)file, len) || sample(&s[5])) return 9;
		if (munmap((void *)anon, len) || sample(&s[6])) return 10;
	}
	// Both interfaces read the same task ledgers. Warm the MIG path
	// before taking the comparison sample.
	task_vm_info_data_t vm;
	mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
	if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vm, &count)) return 11;
	struct sample now;
	if (sample(&now)) return 12;
	if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vm, &count)) return 13;
	printf("task_vm_info balances %d peaks %d\n",
	    vm.internal == now.internal.base.balance && vm.external == now.external.base.balance,
	    vm.internal_peak == now.internal.peak && vm.external_peak == now.external.peak);
	close(fd);
	const char *step[] = {"anon", "read", "same", "repeat", "unmap file", "unmap anon"};
	for (int i = 0; i < 6; i++) {
		printf("%s internal", step[i]);
		delta(s[i].internal, s[i+1].internal);
		printf(" external");
		delta(s[i].external, s[i+1].external);
		printf("\n");
	}
	return 0;
}
