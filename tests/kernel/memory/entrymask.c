// A memory entry asked for, and mapped, with a protection that is a mask (VM_PROT_IS_MASK): as
// much of what is asked as the memory, or the entry, allows. launchservicesd gives the window
// server the page it keeps of the apps that run so, held to reading. Beside it what an entry
// asked outright is told of memory that allows less. It prints the same natively on a Mac as
// under ipswrun.
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>

// The calls of <mach/mach_vm.h>, which an iPhone's SDK leaves out and its library has.
typedef uint64_t mach_vm_address_t, mach_vm_size_t;
extern kern_return_t mach_vm_allocate(vm_map_t task, mach_vm_address_t *address, mach_vm_size_t size, int flags);
extern kern_return_t mach_vm_deallocate(vm_map_t task, mach_vm_address_t address, mach_vm_size_t size);
extern kern_return_t mach_vm_protect(vm_map_t task, mach_vm_address_t address, mach_vm_size_t size, boolean_t maximum, vm_prot_t protection);
extern kern_return_t mach_vm_map(vm_map_t task, mach_vm_address_t *address, mach_vm_size_t size, mach_vm_address_t mask, int flags,
	mem_entry_name_port_t object, uint64_t offset, boolean_t copy, vm_prot_t now, vm_prot_t most, vm_inherit_t inheritance);
extern kern_return_t mach_vm_region_recurse(vm_map_t task, mach_vm_address_t *address, mach_vm_size_t *size, natural_t *depth,
	vm_region_recurse_info_t info, mach_msg_type_number_t *count);

#define MASK 0x40      // VM_PROT_IS_MASK
#define SHARE 0x400000 // MAP_MEM_VM_SHARE

static mach_vm_size_t page;

// fresh is a page of memory that can be read and written, with a byte in it.
static mach_vm_address_t fresh(void) {
	mach_vm_address_t at = 0;
	mach_vm_allocate(mach_task_self(), &at, page, VM_FLAGS_ANYWHERE);
	*(volatile char *)at = 7;
	return at;
}

// mapped is one mapping of an entry: what it answered, and what the memory then allows.
static void mapped(mach_port_t entry, vm_prot_t now, vm_prot_t most) {
	mach_vm_address_t to = 0;
	kern_return_t kr = mach_vm_map(mach_task_self(), &to, page, 0, VM_FLAGS_ANYWHERE, entry, 0, 0, now, most, VM_INHERIT_NONE);
	printf("   mapped with %#x and at most %#x: %d", now, most, kr);
	if (kr == KERN_SUCCESS) {
		mach_vm_address_t at = to;
		mach_vm_size_t size = 0;
		natural_t depth = 9;
		vm_region_submap_info_data_64_t info;
		mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
		kr = mach_vm_region_recurse(mach_task_self(), &at, &size, &depth, (vm_region_recurse_info_t)&info, &count);
		printf(", it allows %d and at most %d", kr == KERN_SUCCESS && at == to ? info.protection : -1, kr == KERN_SUCCESS && at == to ? info.max_protection : -1);
		if (info.protection & VM_PROT_READ) {
			printf(", its first byte %d", *(volatile char *)to);
		}
		mach_vm_deallocate(mach_task_self(), to, page);
	}
	printf("\n");
}

// entry is one entry asked of memory, and each way it is then mapped.
static void entry(const char *what, mach_vm_address_t at, vm_prot_t asked) {
	memory_object_size_t size = page;
	mach_port_t made = MACH_PORT_NULL;
	kern_return_t kr = mach_make_memory_entry_64(mach_task_self(), &size, at, asked, &made, MACH_PORT_NULL);
	printf("%s, asked with %#x: %d\n", what, asked, kr);
	if (kr != KERN_SUCCESS) {
		return;
	}
	static const vm_prot_t ways[][2] = {{1, 1}, {1, 3}, {3, 3}, {MASK | 3, MASK | 3}, {MASK | 3, 3}, {3, MASK | 3}, {MASK | 1, MASK | 3},
		{MASK, MASK}, {MASK, MASK | 3}, {MASK | 2, MASK | 2}, {MASK | 7, MASK | 7}, {1, MASK | 3}};
	for (unsigned i = 0; i < sizeof ways / sizeof ways[0]; i++) {
		mapped(made, ways[i][0], ways[i][1]);
	}
	mach_port_deallocate(mach_task_self(), made);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	page = vm_page_size;
	mach_vm_address_t at = fresh();
	entry("memory to read and write", at, SHARE | MASK | 3);
	entry("memory to read and write", at, SHARE | MASK | 1);
	entry("memory to read and write", at, SHARE | MASK);
	entry("memory to read and write", at, SHARE | 3);
	entry("memory to read and write", at, SHARE);
	entry("memory to read and write", at, 0);

	at = fresh();
	printf("held to reading at most: %d\n", mach_vm_protect(mach_task_self(), at, page, 1, VM_PROT_READ));
	entry("memory held to reading at most", at, SHARE | MASK | 3);
	entry("memory held to reading at most", at, MASK | 3);
	entry("memory held to reading at most", at, SHARE | 3);
	entry("memory held to reading at most", at, 3);
	entry("memory held to reading at most", at, SHARE | 1);
	entry("memory held to reading at most", at, 0);

	at = fresh();
	printf("held to reading for now: %d\n", mach_vm_protect(mach_task_self(), at, page, 0, VM_PROT_READ));
	entry("memory held to reading for now", at, SHARE | MASK | 3);
	entry("memory held to reading for now", at, MASK | 3);
	entry("memory held to reading for now", at, SHARE | 3);
	entry("memory held to reading for now", at, 3);
	entry("memory held to reading for now", at, 1);
	entry("memory held to reading for now", at, 0);

	at = fresh();
	printf("held to nothing for now: %d\n", mach_vm_protect(mach_task_self(), at, page, 0, VM_PROT_NONE));
	entry("memory held to nothing for now", at, SHARE | MASK | 3);
	entry("memory held to nothing for now", at, MASK | 3);
	entry("memory held to nothing for now", at, SHARE | 1);
	entry("memory held to nothing for now", at, 3);
	entry("memory held to nothing for now", at, 1);
	entry("memory held to nothing for now", at, 0);
	return 0;
}
