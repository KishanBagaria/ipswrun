// Compare this task's purgeable ledgers without requesting any purge.
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

extern kern_return_t mach_vm_allocate(vm_map_t, mach_vm_address_t *, mach_vm_size_t, int);
extern kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);
extern kern_return_t mach_vm_purgable_control(vm_map_t, mach_vm_address_t, vm_purgable_t, int *);

enum {internal, alt, foot, dirty, table, grabbed, kern, iopl, upl, vol, nonvol, vcomp, ncomp, fields};
static const char *names[fields] = {
	"internal", "alternate_accounting", "phys_footprint", "memorystatus_dirty_time",
	"page_table", "pages_grabbed", "pages_grabbed_kern", "pages_grabbed_iopl", "pages_grabbed_upl",
	"purgeable_volatile", "purgeable_nonvolatile", "purgeable_volatile_compress", "purgeable_nonvolatile_compress"
};
static int index_of[fields], count;
static int locate(void) {
	struct { char name[32], group[32], units[32]; } records[64];
	int n = 64;
	if (syscall(373, 2, records, &n, NULL)) return 1;
	for (int i = 0; i < fields; i++) {
		int j = 0;
		while (j < n && strcmp(names[i], records[j].name)) j++;
		if (j == n) return 1;
		index_of[i] = j;
		if (count <= j) count = j + 1;
	}
	return 0;
}

struct entry {
	int64_t balance, credit, debit, limit, period, last;
};
struct entry_v2 {
	struct entry base;
	int64_t peak, reserved[4];
};
struct sample {
	int64_t value[fields];
};

static int sample(struct sample *s) {
	struct entry v1[64];
	struct entry_v2 v2[64];
	int n = count;
	if (syscall(373, 1, getpid(), v1, &n) || n != count) return 1;
	if (syscall(373, 4, getpid(), v2, &n) || n != count) return 1;
	for (int i = 0; i < fields; i++) {
		int j = index_of[i];
		struct entry a = v1[j], b = v2[j].base;
		if (a.balance != b.balance || a.credit != b.credit || a.debit != b.debit ||
		    a.balance != a.credit - a.debit ||
		    a.period || b.period || a.limit != b.limit) return 1;
		if (i == internal || i == foot) {
			if (v2[j].peak < b.balance) return 1;
		} else if (a.debit || v2[j].peak != -1 || a.limit != INT64_MAX) return 1;
		s->value[i] = b.balance;
	}
	return 0;
}

int main(void) {
	if (locate()) return 1;
	mach_port_t me = mach_task_self();
	size_t pg = getpagesize(), len = 4 * pg;
	struct sample s[6] = {0};
	// Hold a page on either side so no translation tables need
	// allocating or releasing while sampling the enclosed mapping.
	mach_vm_address_t base = 0;
	if (mach_vm_allocate(me, &base, len + 2 * pg, VM_FLAGS_ANYWHERE)) return 2;
	mach_vm_address_t addr = base + pg;
	if (mach_vm_deallocate(me, addr, len)) return 3;
	*(volatile char *)base = 1;
	*(volatile char *)(addr + len) = 1;
	for (int pass = 0; pass < 2; pass++) {
		if (sample(&s[0])) return 4;
		if (mach_vm_allocate(me, &addr, len, VM_FLAGS_FIXED | VM_FLAGS_PURGABLE) || sample(&s[1])) return 5;
		for (size_t i = 0; i < len; i += pg) *(volatile char *)(addr + i) = 1;
		if (sample(&s[2])) return 6;
		int state = VM_PURGABLE_VOLATILE;
		if (mach_vm_purgable_control(me, addr, VM_PURGABLE_SET_STATE, &state) || sample(&s[3])) return 7;
		state = VM_PURGABLE_NONVOLATILE;
		if (mach_vm_purgable_control(me, addr, VM_PURGABLE_SET_STATE, &state) || sample(&s[4])) return 8;
		if (mach_vm_deallocate(me, addr, len) || sample(&s[5])) return 9;
	}
	if (mach_vm_deallocate(me, base, pg) || mach_vm_deallocate(me, addr + len, pg)) return 10;
	const char *step[] = {"untouched", "populate", "volatile", "nonvolatile", "unmap"};
	for (int i = 0; i < 5; i++) {
		int64_t delta[fields];
		for (int j = 0; j < fields; j++) delta[j] = s[i + 1].value[j] - s[i].value[j];
		printf("%s internal %lld alternate %lld footprint %lld table %lld volatile %lld nonvolatile %lld grabs %lld/%lld/%lld/%lld\n",
		    step[i], delta[internal], delta[alt], delta[foot], delta[table], delta[vol], delta[nonvol],
		    delta[grabbed], delta[kern], delta[iopl], delta[upl]);
	}
	return 0;
}
