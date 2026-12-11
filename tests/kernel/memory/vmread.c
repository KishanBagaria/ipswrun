// Memory of a task given by the kernel as memory of a message (mach_vm_read), as a program that
// looks at its own or another's memory reads it: what it is given, and what it is told of memory
// that is not there or may not be read. It prints the same natively on a Mac as under ipswrun.
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

// The calls of <mach/mach_vm.h>, which an iPhone's SDK leaves out and its library has.
typedef uint64_t mach_vm_address_t, mach_vm_size_t;
extern kern_return_t mach_vm_allocate(vm_map_t task, mach_vm_address_t *address, mach_vm_size_t size, int flags);
extern kern_return_t mach_vm_deallocate(vm_map_t task, mach_vm_address_t address, mach_vm_size_t size);
extern kern_return_t mach_vm_protect(vm_map_t task, mach_vm_address_t address, mach_vm_size_t size, boolean_t maximum, vm_prot_t protection);
extern kern_return_t mach_vm_read(vm_map_t task, mach_vm_address_t address, mach_vm_size_t size, vm_offset_t *data, mach_msg_type_number_t *count);

static mach_vm_size_t page;

// read is one mach_vm_read: what it answered, how much it gave, whether what it gave is what is
// there and begins a page, and whether the count is left as it was when nothing is given.
static void read_of(const char *what, mach_vm_address_t from, mach_vm_size_t size) {
	vm_offset_t data = 0;
	mach_msg_type_number_t count = 77;
	kern_return_t kr = mach_vm_read(mach_task_self(), from, size, &data, &count);
	printf("%s: %d", what, kr);
	if (kr != KERN_SUCCESS) {
		printf(", the count left %d, memory given %d\n", count == 77, data != 0);
		return;
	}
	printf(", %u bytes", count);
	if (data != 0) {
		printf(", the same as there are %d, at the start of a page %d", memcmp((void *)data, (void *)(uintptr_t)from, count) == 0, (data & (page - 1)) == 0);
		mach_vm_deallocate(mach_task_self(), data, count);
	} else {
		printf(", and no memory");
	}
	printf("\n");
}

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	mach_port_t task = mach_task_self();
	page = (mach_vm_size_t)getpagesize();
	mach_vm_address_t at = 0;
	if (mach_vm_allocate(task, &at, 4 * page, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
		printf("no memory to read\n");
		return 1;
	}
	for (mach_vm_size_t i = 0; i < 4 * page; i++) {
		((unsigned char *)(uintptr_t)at)[i] = (unsigned char)(i * 7 + i / page);
	}
	read_of("100 bytes within a page", at + 10, 100);
	read_of("two pages", at, 2 * page);
	read_of("two bytes across the edge of a page", at + page - 1, 2);
	read_of("no bytes", at, 0);
	read_of("no bytes of memory that is not there", 0, 0);

	// The data given is a copy: what is there changes, and what was given does not.
	vm_offset_t data = 0;
	mach_msg_type_number_t count = 0;
	kern_return_t kr = mach_vm_read(task, at, 16, &data, &count);
	unsigned char was = kr == KERN_SUCCESS ? *(unsigned char *)data : 0;
	*(unsigned char *)(uintptr_t)at ^= 0xff;
	printf("what was given once what is there is changed: %d, as it was %d\n", kr, kr == KERN_SUCCESS && *(unsigned char *)data == was);

	mach_vm_deallocate(task, at + 2 * page, page);
	read_of("a page that is not there", at + 2 * page, 16);
	read_of("bytes that run into a page that is not there", at + 2 * page - 1, 2);
	read_of("bytes that begin in a page that is not there", at + 3 * page - 1, 2);
	read_of("at nothing", 0, 16);
	mach_vm_protect(task, at + 3 * page, page, 0, VM_PROT_NONE);
	read_of("a page that may not be read", at + 3 * page, 16);
	mach_vm_protect(task, at + page, page, 0, VM_PROT_READ);
	read_of("a page that may only be read", at + page, 16);
	read_of("a size of more than four gigabytes", at, 0x100000001ull);
	read_of("a stretch that runs past the last address", ~0ull - 8, 16);
	return 0;
}
