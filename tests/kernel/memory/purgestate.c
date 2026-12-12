// Purgeable object state across protection splits, wiring and refaults.
#include <mach/mach.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

extern kern_return_t mach_vm_purgable_control(vm_map_t, mach_vm_address_t, vm_purgable_t, int *);
extern kern_return_t mach_vm_region_recurse(vm_map_read_t, mach_vm_address_t *, mach_vm_size_t *, natural_t *, vm_region_recurse_info_t, mach_msg_type_number_t *);

static int control(char *p, int op, int value) {
	int kr = mach_vm_purgable_control(mach_task_self(), (uintptr_t)p, op, &value);
	return kr ? -kr : value;
}

static unsigned resident(char *p) {
	mach_vm_address_t addr = (uintptr_t)p;
	mach_vm_size_t size;
	struct vm_region_submap_info_64 info = {0};
	unsigned depth = 0, n = VM_REGION_SUBMAP_INFO_COUNT_64;
	if (mach_vm_region_recurse(mach_task_self(), &addr, &size, &depth, (vm_region_recurse_info_t)&info, &n)) return ~0U;
	return info.pages_resident;
}

static void pages(char *p, int s) {
	char v[3];
	if (mincore(p, 3*s, v)) { perror("mincore"); return; }
	printf("pages %02x %02x %02x\n", (unsigned char)v[0], (unsigned char)v[1], (unsigned char)v[2]);
}

int main(void) {
	int s = getpagesize();
	for (int shared = 0; shared <= 1; shared++) {
		char *p = mmap(NULL, 3*s, PROT_READ|PROT_WRITE, MAP_ANON|(shared ? MAP_SHARED : MAP_PRIVATE), VM_FLAGS_PURGABLE, 0);
		if (p == MAP_FAILED) return 1;
		printf("shared %d deny %d flags %d kernel %d\n", shared, control(p,0,3), control(p,0,8), control(p,3,0));
		pages(p,s);
		p[0] = 11;
		pages(p,s);
		p[s] = 12; p[2*s] = 13;
		if (mprotect(p+s,s,PROT_READ)) return 2;
		printf("readonly %d\n",control(p+s,0,1));
		printf("volatile %d\n",control(p,0,1));
		pages(p,s);
		printf("split %d %d\n",control(p+s,1,0),control(p+2*s,1,0));
		printf("empty %d\n",control(p+2*s,0,2));
		pages(p,s);
		printf("resident %u %u %u\n",resident(p),resident(p+s),resident(p+2*s));
		printf("volatile again %d\n",control(p,0,1));
		printf("state %d bytes %d %d %d\n",control(p,1,0),p[0],p[s],p[2*s]);
		pages(p,s);
		printf("keep %d\n",control(p,0,0));
		p[0]=21; p[2*s]=23;
		printf("wire %d\n",mlock(p,s));
		printf("empty wired %d\n",control(p,0,2));
		pages(p,s);
		printf("wired bytes %d %d\n",p[0],p[2*s]);
		if (munlock(p,s)) return 3;
		printf("debug %d\n",control(p,0,0x1000));
		printf("rearm %d\n",control(p,0,1));
		printf("debug state %d byte %d\n",control(p,1,0),p[0]);
		if (munmap(p,3*s)) return 4;
	}
	// One page beyond MAX_PAGE_RANGE_QUERY, with a guarded second copyout.
	size_t chunk = (1UL << 30) / s, bytes = (chunk+1)*s;
	char *span = mmap(NULL, bytes, PROT_READ|PROT_WRITE, MAP_ANON|MAP_PRIVATE, -1, 0);
	unsigned char *vec = mmap(NULL, chunk+s, PROT_READ|PROT_WRITE, MAP_ANON|MAP_PRIVATE, -1, 0);
	if (span == MAP_FAILED || vec == MAP_FAILED) return 5;
	span[bytes-s]=1;
	int r = mincore(span,bytes,(char *)vec);
	printf("long %d %02x %02x %02x\n", r, vec[0], vec[chunk-1], vec[chunk]);
	memset(vec,0,chunk+s);
	if (mprotect(vec+chunk,s,PROT_READ)) return 6;
	r = mincore(span,bytes,(char *)vec);
	printf("guard %d %d %02x %02x %02x\n",r,errno,vec[0],vec[chunk-1],vec[chunk]);
	return 0;
}
