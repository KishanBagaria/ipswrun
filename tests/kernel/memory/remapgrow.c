// A table remapped into the start of a larger mapping, and the larger one remapped whole, as
// AttributeGraph grows its tables: what the second mapping sees and whether it is shared. Then a
// range remapped onto itself, of one mapping and of two, and a range that starts within a page,
// remapped as of old (to its first page and size) and as VM_FLAGS_RETURN_DATA_ADDR asks.
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdio.h>
// pages is how many pages the mapping at at is, as mach_vm_region says.
static unsigned long long pages(mach_vm_address_t at) {
	mach_vm_size_t size = 0;
	vm_region_basic_info_data_64_t info;
	mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
	mach_port_t object;
	if (mach_vm_region(mach_task_self(), &at, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object) != KERN_SUCCESS)
		return 0;
	return size / vm_page_size;
}
int main(void) {
	mach_vm_address_t a = 0, b = 0, c = 0;
	mach_vm_allocate(mach_task_self(), &a, 0x100000, VM_FLAGS_ANYWHERE);
	((char *)a)[0x10] = 'A';
	mach_vm_allocate(mach_task_self(), &b, 0x400000, VM_FLAGS_ANYWHERE);
	((char *)b)[0x200010] = 'B';
	vm_prot_t cur, max;
	kern_return_t kr = mach_vm_remap(mach_task_self(), &b, 0x100000, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(), a, FALSE, &cur, &max, VM_INHERIT_NONE);
	printf("first: %d %d/%d %c\n", kr, cur, max, ((char *)b)[0x10]);
	kr = mach_vm_remap(mach_task_self(), &c, 0x400000, 0, VM_FLAGS_ANYWHERE, mach_task_self(), b, FALSE, &cur, &max, VM_INHERIT_NONE);
	printf("second: %d %d/%d %c %c\n", kr, cur, max, ((char *)c)[0x10], ((char *)c)[0x200010]);
	((char *)c)[0x11] = 'x'; ((char *)c)[0x200011] = 'y';
	printf("shared: %c %c %c\n", ((char *)a)[0x11] ? ((char *)a)[0x11] : '-', ((char *)b)[0x11] ? ((char *)b)[0x11] : '-', ((char *)b)[0x200011] ? ((char *)b)[0x200011] : '-');

	// One mapping, remapped onto itself.
	mach_vm_size_t P = vm_page_size;
	mach_vm_address_t d = 0, t;
	mach_vm_allocate(mach_task_self(), &d, 2 * P, VM_FLAGS_ANYWHERE);
	((char *)d)[0x10] = 'D';
	t = d;
	kr = mach_vm_remap(mach_task_self(), &t, 2 * P, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(), d, FALSE, &cur, &max, VM_INHERIT_DEFAULT);
	printf("onto itself: %d %s %c\n", kr, t == d ? "in place" : "elsewhere", ((char *)d)[0x10]);

	// Two mappings, a page of another's and pages of its own, remapped onto themselves.
	mach_vm_address_t s = 0, e = 0;
	mach_vm_allocate(mach_task_self(), &s, P, VM_FLAGS_ANYWHERE);
	((char *)s)[0x10] = 'S';
	mach_vm_allocate(mach_task_self(), &e, 4 * P, VM_FLAGS_ANYWHERE);
	kr = mach_vm_remap(mach_task_self(), &e, P, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(), s, FALSE, &cur, &max, VM_INHERIT_DEFAULT);
	((char *)e)[P + 0x10] = 'E';
	t = e;
	kr = mach_vm_remap(mach_task_self(), &t, 4 * P, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(), e, FALSE, &cur, &max, VM_INHERIT_DEFAULT);
	((char *)e)[0x11] = 'x';
	printf("two onto themselves: %d %s %c %c %c\n", kr, t == e ? "in place" : "elsewhere", ((char *)e)[0x10], ((char *)e)[P + 0x10], ((char *)s)[0x11] ? ((char *)s)[0x11] : '-');

	// A page's worth from within the first page of the two, into a page with another mapping
	// after it.
	mach_vm_address_t h = 0;
	mach_vm_allocate(mach_task_self(), &h, 2 * P, VM_FLAGS_ANYWHERE);
	((char *)h)[P + 0x10] = 'G';
	mach_vm_deallocate(mach_task_self(), h, P);
	t = h;
	kr = mach_vm_remap(mach_task_self(), &t, P, 0, VM_FLAGS_FIXED, mach_task_self(), e + 0x1000, FALSE, &cur, &max, VM_INHERIT_DEFAULT);
	printf("within a page: %d %s, %llu page(s), %c %c\n", kr, t == h ? "in place" : "elsewhere", pages(h), ((char *)h)[0x10], ((char *)h)[P + 0x10]);
	t = 0;
	kr = mach_vm_remap(mach_task_self(), &t, P, 0, VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR, mach_task_self(), e + 0x1000, FALSE, &cur, &max, VM_INHERIT_DEFAULT);
	if (kr == KERN_SUCCESS)
		printf("within a page, its data's address: %d +%#llx, %llu page(s), %c %c\n", kr, t & (P - 1), pages(t & ~(P - 1)), ((char *)t)[0x10 - 0x1000], ((char *)t)[P + 0x10 - 0x1000]);
	else
		printf("within a page, its data's address: %d\n", kr);
	return 0;
}
