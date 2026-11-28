// mach_vm_reallocate, by which the malloc of macOS 27 grows a large block: what becomes of
// memory given to it, in each way it may be asked, and what it refuses. The call is in no
// source and has no header: it is made by the library's own stub for it, found by name, and a
// release that has none says so. It prints the same natively on a Mac as under ipswrun.
#include <dlfcn.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

// The calls of <mach/mach_vm.h>, which an iPhone's SDK leaves out and its library has.
typedef uint64_t mach_vm_address_t, mach_vm_size_t;
extern kern_return_t mach_vm_allocate(vm_map_t task, mach_vm_address_t *address, mach_vm_size_t size, int flags);
extern kern_return_t mach_vm_deallocate(vm_map_t task, mach_vm_address_t address, mach_vm_size_t size);
extern kern_return_t mach_vm_protect(vm_map_t task, mach_vm_address_t address, mach_vm_size_t size, boolean_t set_maximum, vm_prot_t protection);
extern kern_return_t mach_vm_inherit(vm_map_t task, mach_vm_address_t address, mach_vm_size_t size, vm_inherit_t inheritance);
extern kern_return_t mach_vm_region(vm_map_t task, mach_vm_address_t *address, mach_vm_size_t *size, vm_region_flavor_t flavor, vm_region_info_t info, mach_msg_type_number_t *count, mach_port_t *object);

#define PAGE 16384ull

static kern_return_t (*reallocate)(mach_port_t task, uint64_t address, uint64_t size, uint64_t *new_address, uint64_t new_size, uint64_t mask, uint32_t keep, uint32_t flags);

// mapped says what the memory at a place is: nothing, or how it may be used and how a copy of
// the process has it.
static const char *mapped(uint64_t at) {
	static char text[8][64];
	static int next;
	char *t = text[next++ % 8];
	mach_vm_address_t a = at;
	mach_vm_size_t size = 0;
	vm_region_basic_info_data_64_t info;
	mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
	mach_port_t object;
	kern_return_t kr = mach_vm_region(mach_task_self(), &a, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object);
	if (kr || a > at)
		snprintf(t, 64, "no memory");
	else
		snprintf(t, 64, "memory used as %d of %d, inherited as %d", info.protection, info.max_protection, info.inheritance);
	return t;
}

// fresh is so many pages of new memory, filled with a letter.
static uint64_t fresh(int pages, char fill) {
	mach_vm_address_t a = 0;
	mach_vm_allocate(mach_task_self(), &a, pages * PAGE, VM_FLAGS_ANYWHERE);
	memset((void *)a, fill, pages * PAGE);
	return a;
}

// tried asks for memory to be made another size and says what came of it. moves says the
// memory cannot stay where it is, so that where it went may be said: where it can, a kernel
// may leave it or move it.
static void tried(const char *what, uint64_t a, uint64_t size, uint64_t new_size, uint64_t mask, uint32_t keep, uint32_t flags, int moves, int readable) {
	uint64_t at = a;
	kern_return_t kr = reallocate(mach_task_self(), a, size, &at, new_size, mask, keep, flags);
	printf("%s: %d", what, kr);
	if (kr) {
		printf("; the address it gave is %s; what was there: %s\n", at == a ? "as it was" : "another", mapped(a));
		return;
	}
	char *p = (char *)at;
	if (moves)
		printf("; it is %s", at == a ? "where it was" : "elsewhere");
	if (readable) {
		printf("; it begins with %c and what was there ends with %c", p[0], p[size - 1]);
		if (new_size > size)
			printf("; the rest begins with %d and ends with %d", p[size], p[new_size - 1]);
	}
	printf("; what was there is now %s", mapped(at));
	if (new_size > size)
		printf(", and the rest %s", mapped(at + size));
	if (moves && at != a) {
		printf("; the old place is %s", mapped(a));
		if (keep && readable) {
			char *old = (char *)a;
			printf(", and reads %d", old[0]);
			old[0] = 'Z';
			printf("; written, the new still reads %c", p[0]);
		}
	}
	if (mask)
		printf("; it is where the mask lets it be: %d", (at & mask) == 0);
	printf("\n");
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	reallocate = dlsym(RTLD_DEFAULT, "_kernelrpc_mach_vm_reallocate");
	if (!reallocate) {
		printf("this release has no mach_vm_reallocate\n");
		return 0;
	}
	const uint32_t anywhere = 1;
	uint64_t a;
	a = fresh(4, 'a');
	tried("4 pages made 8, anywhere", a, 4 * PAGE, 8 * PAGE, 0, 0, anywhere, 0, 1);
	a = fresh(8, 'b');
	tried("the first 4 of 8 made 8, which cannot stay", a, 4 * PAGE, 8 * PAGE, 0, 0, anywhere, 1, 1);
	a = fresh(8, 'c');
	tried("the middle 4 of 8 made 8", a + 2 * PAGE, 4 * PAGE, 8 * PAGE, 0, 0, anywhere, 1, 1);
	a = fresh(8, 'd');
	tried("the same, the old place kept", a, 4 * PAGE, 8 * PAGE, 0, 1, anywhere, 1, 1);
	a = fresh(4, 'e');
	tried("with room after it, the old place kept", a, 4 * PAGE, 8 * PAGE, 0, 1, anywhere, 0, 1);
	a = fresh(4, 'f');
	tried("with a mask of 4 MB less one", a, 4 * PAGE, 8 * PAGE, 0x3fffff, 0, anywhere, 0, 1);
	a = fresh(4, 'g');
	tried("with malloc's flags (anywhere, and for its large blocks)", a, 4 * PAGE, 8 * PAGE, 0x3fffff, 0, 0x3000001, 0, 1);
	a = fresh(8, 'h');
	mach_vm_protect(mach_task_self(), a, 4 * PAGE, 0, VM_PROT_READ);
	tried("memory that may only be read, which cannot stay", a, 4 * PAGE, 8 * PAGE, 0, 0, anywhere, 1, 1);
	a = fresh(8, 'i');
	mach_vm_inherit(mach_task_self(), a, 4 * PAGE, VM_INHERIT_NONE);
	tried("memory a copy of the process is not given, which cannot stay", a, 4 * PAGE, 8 * PAGE, 0, 0, anywhere, 1, 1);
	a = fresh(8, 'w');
	mach_vm_protect(mach_task_self(), a + 2 * PAGE, 2 * PAGE, 0, VM_PROT_READ);
	tried("2 pages that may be written and 2 that may only be read, which cannot stay", a, 4 * PAGE, 8 * PAGE, 0, 0, anywhere, 1, 1);
	a = fresh(8, 'x');
	mach_vm_protect(mach_task_self(), a, 2 * PAGE, 0, VM_PROT_READ);
	tried("2 that may only be read and 2 that may be written, which cannot stay", a, 4 * PAGE, 8 * PAGE, 0, 0, anywhere, 1, 1);
	a = fresh(8, 'y');
	mach_vm_protect(mach_task_self(), a, 4 * PAGE, 0, VM_PROT_READ);
	mach_vm_inherit(mach_task_self(), a, 4 * PAGE, VM_INHERIT_NONE);
	tried("memory that may only be read and a copy is not given, the old place kept", a, 4 * PAGE, 8 * PAGE, 0, 1, anywhere, 1, 0);
	a = fresh(8, 'j');
	tried("to the size it is", a, 8 * PAGE, 8 * PAGE, 0, 0, anywhere, 1, 1);
	a = fresh(4, 'k');
	mach_vm_protect(mach_task_self(), a, 4 * PAGE, 0, VM_PROT_NONE);
	tried("memory that may not be touched, to the size it is", a, 4 * PAGE, 4 * PAGE, 0, 0, anywhere, 1, 0);

	a = fresh(4, 'l');
	tried("not anywhere (flags 0)", a, 4 * PAGE, 8 * PAGE, 0, 0, 0, 0, 0);
	a = fresh(8, 'm');
	mach_vm_deallocate(mach_task_self(), a + 4 * PAGE, 4 * PAGE);
	tried("not anywhere, with room after it", a, 4 * PAGE, 8 * PAGE, 0, 0, 0, 0, 0);
	a = fresh(8, 'n');
	tried("made smaller", a, 8 * PAGE, 4 * PAGE, 0, 0, anywhere, 0, 0);
	a = fresh(4, 'o');
	tried("made nothing", a, 4 * PAGE, 0, 0, 0, anywhere, 0, 0);
	a = fresh(4, 'p');
	tried("of no size", a, 0, 8 * PAGE, 0, 0, anywhere, 0, 0);
	a = fresh(4, 'q');
	tried("to a size that is no whole page", a, 4 * PAGE, 8 * PAGE + 100, 0, 0, anywhere, 0, 0);
	a = fresh(4, 'r');
	tried("from inside a page", a + 100, 4 * PAGE, 8 * PAGE, 0, 0, anywhere, 0, 0);
	a = fresh(4, 's');
	mach_vm_deallocate(mach_task_self(), a, 4 * PAGE);
	tried("of what is no memory", a, 4 * PAGE, 8 * PAGE, 0, 0, anywhere, 0, 0);
	a = fresh(4, 't');
	mach_vm_deallocate(mach_task_self(), a + 2 * PAGE, 2 * PAGE);
	tried("of 4 pages of which 2 are memory", a, 4 * PAGE, 8 * PAGE, 0, 0, anywhere, 0, 0);
	a = fresh(4, 'A');
	tried("of a size that goes past the end of all addresses", a, 0 - a, 0 - a, 0, 0, anywhere, 0, 0);
	a = fresh(4, 'B');
	tried("of a size that goes past the end of all addresses, to more", a, 0 - a, 0 - a + PAGE, 0, 0, anywhere, 0, 0);
	a = fresh(4, 'C');
	tried("to a size of 2 to the 50th", a, 4 * PAGE, 1ull << 50, 0, 0, anywhere, 0, 0);
	a = fresh(4, 'D');
	tried("to a size of 2 to the 62nd", a, 4 * PAGE, 1ull << 62, 0, 0, anywhere, 0, 0);
	a = fresh(4, 'E');
	tried("of an address with a mark in its top byte", a | (0x5aull << 56), 4 * PAGE, 8 * PAGE, 0, 0, anywhere, 0, 0);
	a = fresh(4, 'u');
	tried("the old place kept, said as 2", a, 4 * PAGE, 8 * PAGE, 0, 2, anywhere, 0, 0);
	a = fresh(4, 'v');
	tried("with a flag there is not (0x80)", a, 4 * PAGE, 8 * PAGE, 0, 0, anywhere | 0x80, 0, 0);
	return 0;
}
