// Query only memory entries created by this process. Empty individual
// purgeable objects through their ports, never the global purge queue.
#include <mach/mach.h>
#include <mach/memory_entry.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

extern kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);
extern kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t,
    int, mem_entry_name_port_t, memory_object_offset_t, boolean_t, vm_prot_t, vm_prot_t, vm_inherit_t);

static void show(mach_port_t entry, const char *step) {
	int state = -1;
	int get = mach_memory_entry_purgable_control(entry, VM_PURGABLE_GET_STATE, &state);
	uint64_t resident = 0, dirty = 0, swapped = 0;
	int counts = mach_memory_entry_get_page_counts(entry, &resident, &dirty, &swapped);
	printf("%s get %d state %d counts %d resident %llu dirty %llu swapped %llu\n",
	    step, get, state, counts, resident, dirty, swapped);
}

static void change(mach_port_t entry, int control, int state) {
	int old = state;
	int kr = mach_memory_entry_purgable_control(entry, control, &old);
	printf("control %d state %d result %d returned %d\n", control, state, kr, old);
}

static int trial(const char *name, int flags) {
	size_t pg = getpagesize();
	memory_object_size_t size = 4 * pg;
	mach_port_t me = mach_task_self(), entry;
	vm_prot_t rw = VM_PROT_READ | VM_PROT_WRITE;
	printf("%s\n", name);
	if (mach_make_memory_entry_64(me, &size, 0, rw | MAP_MEM_NAMED_CREATE | flags, &entry, MACH_PORT_NULL)) return 1;
	show(entry, "created");
	change(entry, 99, 0);
	change(entry, VM_PURGABLE_SET_STATE_FROM_KERNEL, 0);
	change(entry, VM_PURGABLE_SET_STATE, -1);
	change(entry, VM_PURGABLE_SET_STATE, VM_PURGABLE_DENY);
	change(entry, VM_PURGABLE_SET_STATE, VM_PURGABLE_VOLATILE);
	show(entry, "unmapped");
	change(entry, VM_PURGABLE_SET_STATE, VM_PURGABLE_NONVOLATILE);

	mach_vm_address_t addr = 0;
	if (mach_vm_map(me, &addr, size, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE, rw, rw, VM_INHERIT_NONE)) return 2;
	volatile char *p = (volatile char *)addr;
	show(entry, "mapped");
	(void)p[0];
	show(entry, "read");
	p[0] = 0;
	show(entry, "same");
	p[0] = 42;
	show(entry, "write after read");
	p[2 * pg] = 42;
	show(entry, "sparse");
	p[pg] = 0;
	show(entry, "first zero write");
	change(entry, VM_PURGABLE_SET_STATE, VM_PURGABLE_VOLATILE);
	show(entry, "after volatile");
	if (flags & MAP_MEM_PURGABLE) {
		change(entry, VM_PURGABLE_SET_STATE, VM_PURGABLE_EMPTY);
		show(entry, "empty");
		change(entry, VM_PURGABLE_SET_STATE, VM_PURGABLE_VOLATILE);
		show(entry, "still empty");
		change(entry, VM_PURGABLE_SET_STATE, VM_PURGABLE_NONVOLATILE);
		printf("contents after empty %d\n", p[2 * pg]);
		p[pg] = 1;
		show(entry, "refilled");
	}
	if (mach_vm_deallocate(me, addr, size)) return 3;
	show(entry, "unmapped again");
	if (flags & MAP_MEM_PURGABLE) {
		change(entry, VM_PURGABLE_SET_STATE, VM_PURGABLE_EMPTY);
		show(entry, "empty unmapped");
	}
	return mach_port_deallocate(me, entry);
}

int main(void) {
	return trial("plain", 0) || trial("tagged", MAP_MEM_LEDGER_TAGGED) ||
	    trial("purgeable", MAP_MEM_PURGABLE) ||
	    trial("tagged purgeable", MAP_MEM_PURGABLE | MAP_MEM_LEDGER_TAGGED);
}
