// Mach VM fidelity: mach_vm_region_recurse (4815), exact protections on mach_vm_map (4811) and
// mach_vm_remap (4813), max_protection enforcement in mach_make_memory_entry_64 (4817),
// VM_PROT_COPY in mach_vm_protect, mmap MAP_FIXED below 4 GB (__PAGEZERO), and madvise
// (MADV_DONTNEED/FREE/FREE_REUSABLE/PAGEOUT/ZERO). Prints the same natively on macOS 27.2.1 as
// under ipswrun on macOS 27; on the releases before, whose library asks the kernel for the
// region's record as it was then, the count of what came back is 19 where it is 21 now.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define PG 16384

// Declared explicitly because iOS SDK omits <mach/mach_vm.h>.
extern kern_return_t mach_vm_allocate(vm_map_t, mach_vm_address_t *, mach_vm_size_t, int);
extern kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);
extern kern_return_t mach_vm_protect(vm_map_t, mach_vm_address_t, mach_vm_size_t, boolean_t, vm_prot_t);
extern kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int, mem_entry_name_port_t, memory_object_offset_t, boolean_t, vm_prot_t, vm_prot_t, vm_inherit_t);
extern kern_return_t mach_vm_remap(vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int, vm_map_t, mach_vm_address_t, boolean_t, vm_prot_t *, vm_prot_t *, vm_inherit_t);
extern kern_return_t mach_vm_region(vm_map_read_t, mach_vm_address_t *, mach_vm_size_t *, vm_region_flavor_t, vm_region_info_t, mach_msg_type_number_t *, mach_port_t *);
extern kern_return_t mach_vm_region_recurse(vm_map_read_t, mach_vm_address_t *, mach_vm_size_t *, natural_t *, vm_region_recurse_info_t, mach_msg_type_number_t *);
extern kern_return_t mach_make_memory_entry_64(vm_map_t, memory_object_size_t *, memory_object_offset_t, vm_prot_t, mem_entry_name_port_t *, mem_entry_name_port_t);

static void basic(const char *tag, mach_vm_address_t a) {
	mach_vm_address_t qa = a;
	mach_vm_size_t qs = 0;
	vm_region_basic_info_data_64_t bi;
	mach_msg_type_number_t bc = VM_REGION_BASIC_INFO_COUNT_64;
	mach_port_t obj = 0;
	kern_return_t kr = mach_vm_region(mach_task_self(), &qa, &qs, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&bi, &bc, &obj);
	printf("%s: kr=%d prot=%d max=%d inh=%u shared=%u\n", tag, kr, bi.protection, bi.max_protection, bi.inheritance, bi.shared);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);

	// 1. mach_vm_region_recurse (4815)
	char *m = mmap(NULL, 4 * PG, PROT_NONE, MAP_ANON | MAP_PRIVATE, -1, 0);
	mprotect(m + PG, 2 * PG, PROT_READ | PROT_WRITE);
	m[PG] = 7;
	mach_vm_address_t addr = (mach_vm_address_t)m + PG;
	mach_vm_size_t sz = 0;
	natural_t depth = 0;
	// The newest shape is asked for by its length in words, 21, and not by the name the headers
	// give it, which is the length of whatever shape was newest where this was built.
	union {
		vm_region_submap_info_data_64_t info;
		natural_t words[32];
	} whole;
	memset(&whole, 0, sizeof whole);
	mach_msg_type_number_t cnt = 21;
	kern_return_t kr = mach_vm_region_recurse(mach_task_self(), &addr, &sz, &depth, (vm_region_recurse_info_t)&whole, &cnt);
	printf("recurse v3: kr=%d cnt=%u depth=%u off=%lld sz=%llu prot=%d max=%d inh=%u sub=%d res>=1:%d\n",
	       kr, cnt, depth, (long long)(addr - (mach_vm_address_t)m), (unsigned long long)sz / PG,
	       whole.info.protection, whole.info.max_protection, whole.info.inheritance, whole.info.is_submap, whole.info.pages_resident >= 1);
	mach_msg_type_number_t c_short = VM_REGION_SUBMAP_SHORT_INFO_COUNT_64;
	vm_region_submap_short_info_data_64_t sinfo;
	addr = (mach_vm_address_t)m + PG; depth = 0;
	kr = mach_vm_region_recurse(mach_task_self(), &addr, &sz, &depth, (vm_region_recurse_info_t)&sinfo, &c_short);
	printf("recurse short: kr=%d cnt=%u prot=%d max=%d sub=%d\n", kr, c_short, sinfo.protection, sinfo.max_protection, sinfo.is_submap);
	mach_msg_type_number_t c_bad = VM_REGION_SUBMAP_SHORT_INFO_COUNT_64 - 1;
	addr = (mach_vm_address_t)m + PG; depth = 0;
	printf("recurse too_small=%d past_end=%d\n",
	       mach_vm_region_recurse(mach_task_self(), &addr, &sz, &depth, (vm_region_recurse_info_t)&sinfo, &c_bad),
	       (addr = ~0ull - PG, c_bad = 21, mach_vm_region_recurse(mach_task_self(), &addr, &sz, &depth, (vm_region_recurse_info_t)&whole, &c_bad)));
	munmap(m, 4 * PG);

	// 2. mmap MAP_FIXED below 4 GB (__PAGEZERO)
	uint64_t lows[3] = {0, 0x4000, 0xFFFFC000ULL};
	for (int i = 0; i < 3; i++) {
		errno = 0;
		void *p = mmap((void *)lows[i], PG, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0);
		printf("mmap fixed %#llx: failed=%d errno=%d\n", (unsigned long long)lows[i], p == MAP_FAILED, errno);
	}

	// 3. mach_make_memory_entry_64 & mach_vm_map protection enforcement
	mach_vm_address_t ro = 0;
	mach_vm_allocate(mach_task_self(), &ro, PG, VM_FLAGS_ANYWHERE);
	*(uint32_t *)ro = 0x12345678;
	mach_vm_protect(mach_task_self(), ro, PG, TRUE, VM_PROT_READ);
	memory_object_size_t esz = PG;
	mach_port_t entry = MACH_PORT_NULL;
	printf("entry(ro, RW)=%d\n", mach_make_memory_entry_64(mach_task_self(), &esz, ro, VM_PROT_READ | VM_PROT_WRITE, &entry, MACH_PORT_NULL));
	esz = PG; entry = MACH_PORT_NULL;
	kr = mach_make_memory_entry_64(mach_task_self(), &esz, ro, VM_PROT_READ, &entry, MACH_PORT_NULL);
	mach_vm_address_t m1 = 0, m2 = 0, m3 = 0;
	kern_return_t r1 = mach_vm_map(mach_task_self(), &m1, PG, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
	kern_return_t r2 = mach_vm_map(mach_task_self(), &m2, PG, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE, VM_PROT_READ, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
	kern_return_t r3 = mach_vm_map(mach_task_self(), &m3, PG, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE, VM_PROT_READ, VM_PROT_READ, VM_INHERIT_NONE);
	printf("entry(ro, R)=%d map(RW,RW)=%d map(R,RW)=%d map(R,R)=%d\n", kr, r1, r2, r3);
	if (r3 == 0) {
		basic("mapped ro entry", m3);
		mach_vm_deallocate(mach_task_self(), m3, PG);
	}
	mach_port_deallocate(mach_task_self(), entry);

	// Anonymous mach_vm_map cur > max clamps cur to max
	mach_vm_address_t ma = 0;
	kr = mach_vm_map(mach_task_self(), &ma, PG, 0, VM_FLAGS_ANYWHERE, MACH_PORT_NULL, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ, VM_INHERIT_COPY);
	printf("anon map(RW, R)=%d\n", kr);
	if (kr == 0) {
		basic("anon map clamped", ma);
		mach_vm_deallocate(mach_task_self(), ma, PG);
	}

	// 4. mach_vm_remap preserves exact cur/max protections
	mach_vm_address_t rdst = 0;
	vm_prot_t rcur = 0, rmax = 0;
	kr = mach_vm_remap(mach_task_self(), &rdst, PG, 0, VM_FLAGS_ANYWHERE, mach_task_self(), ro, FALSE, &rcur, &rmax, VM_INHERIT_NONE);
	printf("remap(ro, copy=F)=%d cur=%d max=%d\n", kr, rcur, rmax);
	if (kr == 0) {
		basic("remapped ro", rdst);
		mach_vm_deallocate(mach_task_self(), rdst, PG);
	}

	// 5. VM_PROT_COPY on ro anon and ro shared file
	printf("ro anon: nocopy=%d rx_copy=%d rw_copy=%d\n",
	       mach_vm_protect(mach_task_self(), ro, PG, FALSE, VM_PROT_READ | VM_PROT_WRITE),
	       mach_vm_protect(mach_task_self(), ro, PG, FALSE, VM_PROT_READ | VM_PROT_EXECUTE | VM_PROT_COPY),
	       mach_vm_protect(mach_task_self(), ro, PG, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY));
	*(uint32_t *)ro = 0xdeadbeef;
	basic("ro anon after copy", ro);
	mach_vm_deallocate(mach_task_self(), ro, PG);

	char path[512];
	const char *dir = getenv("TMPDIR");
	snprintf(path, sizeof path, "%s/vmfidelity.%d", dir && *dir ? dir : "/tmp", getpid());
	int rwfd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
	char buf[PG];
	memset(buf, 'A', PG);
	write(rwfd, buf, PG);
	int rofd = open(path, O_RDONLY);
	unlink(path);
	char *sh = mmap(NULL, PG, PROT_READ, MAP_SHARED, rofd, 0);
	printf("ro file: nocopy=%d rw_copy=%d\n",
	       mach_vm_protect(mach_task_self(), (mach_vm_address_t)sh, PG, FALSE, VM_PROT_READ | VM_PROT_WRITE),
	       mach_vm_protect(mach_task_self(), (mach_vm_address_t)sh, PG, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY));
	sh[0] = 'Z';
	char fch = 0;
	pread(rwfd, &fch, 1, 0);
	printf("ro file after write: mem=%c file=%c\n", sh[0], fch);
	basic("ro file after copy", (mach_vm_address_t)sh);
	munmap(sh, PG);
	close(rofd);
	close(rwfd);

	// 6. madvise MADV_DONTNEED, MADV_FREE, MADV_FREE_REUSABLE, MADV_PAGEOUT
	unsigned char *pa = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	memset(pa, 0x55, PG);
	int a_dn = madvise(pa, PG, MADV_DONTNEED);
	int a_fr = madvise(pa, PG, MADV_FREE);
	int a_re = madvise(pa, PG, MADV_FREE_REUSABLE);
	errno = 0;
	int a_po = madvise(pa, PG, MADV_PAGEOUT);
	int e_po = errno;
	printf("madvise: dontneed=%d free=%d reusable=%d pageout=%d(%d) intact=%d\n",
	       a_dn, a_fr, a_re, a_po, e_po, pa[0] == 0x55 && pa[PG - 1] == 0x55);
	munmap(pa, PG);
	return 0;
}
