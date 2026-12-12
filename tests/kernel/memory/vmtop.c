// Query the same VM object before and after faults and a protection split.
#include <mach/mach.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

extern kern_return_t mach_vm_region(vm_map_read_t, mach_vm_address_t *, mach_vm_size_t *, vm_region_flavor_t, vm_region_info_t, mach_msg_type_number_t *, mach_port_t *);

static unsigned probe(const char *label, void *page, unsigned room, unsigned prev) {
	mach_vm_address_t address = (mach_vm_address_t)page;
	mach_vm_size_t size = 0;
	mach_msg_type_number_t count = room;
	mach_port_t object = 99;
	vm_region_top_info_data_t info = {0};
	int r = mach_vm_region(mach_task_self(), &address, &size, VM_REGION_TOP_INFO, (vm_region_info_t)&info, &count, &object);
	if (r) printf("%s error %d\n", label, r);
	else printf("%s count %u port %u mode %u refs %u private %u shared %u id %d same %d\n",
	            label, count, object, info.share_mode, info.ref_count, info.private_pages_resident,
	            info.shared_pages_resident, info.obj_id != 0, info.obj_id == prev);
	return info.obj_id;
}

int main(void) {
	int p = getpagesize();
	char *m = mmap(NULL, 6*p, PROT_NONE, MAP_PRIVATE|MAP_ANON, -1, 0);
	if (m == MAP_FAILED || mprotect(m+p, 4*p, PROT_READ|PROT_WRITE)) return 1;
	probe("short", m+p, 4, 0);
	probe("empty", m+p, 6, 0);
	m[p] = 1;
	unsigned id = probe("one", m+2*p, 5, 0);
	m[3*p] = 1;
	probe("two", m+p, 6, id);
	if (mprotect(m+2*p, p, PROT_READ)) return 1;
	probe("split", m+2*p, 5, id);
	probe("tail", m+3*p, 5, id);
	munmap(m, 6*p);
	m = mmap(NULL, 2*p, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANON, -1, 0);
	if (m == MAP_FAILED) return 1;
	probe("shared empty", m, 5, 0);
	m[0] = 1;
	probe("shared touched", m, 5, 0);
	return munmap(m, 2*p);
}
