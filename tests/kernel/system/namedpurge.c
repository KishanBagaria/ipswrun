// Change the volatility and ledger tag of a named object we own.
// No request to purge memory is issued.
#include <mach/mach.h>
#include <mach/memory_entry.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

extern kern_return_t mach_vm_allocate(vm_map_t, mach_vm_address_t *, mach_vm_size_t, int);
extern kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);
extern kern_return_t mach_vm_purgable_control(vm_map_t, mach_vm_address_t, vm_purgable_t, int *);
extern kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t,
    int, mem_entry_name_port_t, memory_object_offset_t, boolean_t, vm_prot_t, vm_prot_t, vm_inherit_t);

struct entry {
	int64_t balance, credit, debit, limit, period, last;
};
struct sample {
	int64_t internal, alternate, credit, debit, vol, nonvol, excluded, tagged, neural_out, neural_in, total;
};

static int sample(struct sample *s) {
	struct entry l[45];
	task_vm_info_data_t vm;
	mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
	if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vm, &count)) return 1;
	int n = 45;
	if (syscall(373, 1, getpid(), l, &n) || n != 45) return 1;
	if (vm.phys_footprint != l[13].balance ||
	    vm.ledger_purgeable_volatile != l[20].balance ||
	    vm.ledger_purgeable_nonvolatile != l[21].balance ||
	    vm.ledger_tag_neural_nofootprint != l[40].balance ||
	    vm.ledger_tag_neural_footprint != l[41].balance ||
	    vm.ledger_tag_neural_nofootprint_total != l[44].balance) return 1;
	*s = (struct sample){l[5].balance, l[10].balance, l[13].credit, l[13].debit,
	    l[20].balance, l[21].balance, l[24].balance, l[25].balance,
	    l[40].balance, l[41].balance, l[44].balance};
	return 0;
}

static int trial(mach_vm_address_t addr, size_t len, int tagged, struct sample *s) {
	mach_port_t me = mach_task_self(), entry;
	memory_object_size_t size = len;
	vm_prot_t rw = VM_PROT_READ | VM_PROT_WRITE;
	int flags = MAP_MEM_NAMED_CREATE | MAP_MEM_PURGABLE | (tagged ? MAP_MEM_LEDGER_TAGGED : 0);
	if (sample(&s[0])) return 1;
	if (mach_make_memory_entry_64(me, &size, 0, rw | flags, &entry, MACH_PORT_NULL)) return 2;
	if (mach_vm_map(me, &addr, len, 0, VM_FLAGS_FIXED, entry, 0, FALSE, rw, rw, VM_INHERIT_NONE)) return 3;
	if (sample(&s[1])) return 4;
	for (size_t i = 0; i < len; i += getpagesize()) *(volatile char *)(addr + i) = 1;
	if (sample(&s[2])) return 5;
	int state = VM_PURGABLE_VOLATILE;
	if (mach_vm_purgable_control(me, addr, VM_PURGABLE_SET_STATE, &state) || sample(&s[3])) return 6;
	if (mach_memory_entry_ownership(entry, me, VM_LEDGER_TAG_NEURAL, 0) || sample(&s[4])) return 7;
	state = VM_PURGABLE_NONVOLATILE;
	if (mach_vm_purgable_control(me, addr, VM_PURGABLE_SET_STATE, &state) || sample(&s[5])) return 8;
	if (mach_memory_entry_ownership(entry, me, VM_LEDGER_TAG_NONE, 0) || sample(&s[6])) return 9;
	if (tagged && mach_memory_entry_ownership(entry, me, VM_LEDGER_TAG_DEFAULT, 0)) return 10;
	if (sample(&s[7])) return 11;
	for (int i = 0; i < 2; i++) {
		int kr = tagged == i ? mach_port_deallocate(me, entry) : mach_vm_deallocate(me, addr, len);
		if (kr || sample(&s[8 + i])) return 12;
	}
	return 0;
}

int main(void) {
	size_t pg = getpagesize(), len = 4 * pg;
	mach_port_t me = mach_task_self();
	// Keep the translation tables resident during both lifetimes.
	mach_vm_address_t base = 0;
	if (mach_vm_allocate(me, &base, len + 2 * pg, VM_FLAGS_ANYWHERE)) return 13;
	if (mach_vm_deallocate(me, base + pg, len)) return 14;
	*(volatile char *)base = 1;
	*(volatile char *)(base + pg + len) = 1;
	struct sample results[2][10] = {0};
	for (int pass = 0; pass < 2; pass++) {
		for (int tagged = 0; tagged < 2; tagged++) {
			int error = trial(base + pg, len, tagged, results[tagged]);
			if (error) return error;
		}
	}
	if (mach_vm_deallocate(me, base, pg) || mach_vm_deallocate(me, base + pg + len, pg)) return 15;
	for (int tagged = 0; tagged < 2; tagged++) {
		printf("%s\n", tagged ? "tagged" : "plain");
		const char *step[] = {"map", "write", "volatile", "neural", "nonvolatile", "clear tag",
		    "restore", tagged ? "unmap" : "drop", tagged ? "drop" : "unmap"};
		for (int i = 0; i < 9; i++) {
			if (!tagged && i == 6) continue;
			struct sample a = results[tagged][i], b = results[tagged][i + 1];
			printf("%s internal %lld alt %lld footprint +%lld -%lld purge %lld/%lld tag %lld/%lld neural %lld/%lld total %lld\n",
			    step[i], b.internal - a.internal, b.alternate - a.alternate, b.credit - a.credit,
			    b.debit - a.debit, b.vol - a.vol, b.nonvol - a.nonvol, b.excluded - a.excluded,
			    b.tagged - a.tagged, b.neural_out - a.neural_out, b.neural_in - a.neural_in, b.total - a.total);
		}
	}
	return 0;
}
