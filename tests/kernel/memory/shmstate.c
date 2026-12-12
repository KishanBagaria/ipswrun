// POSIX shared memory has a name, descriptors and VM mappings with
// distinct lifetimes. Size a sparse object and touch only the endpoints.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdio.h>
#include <semaphore.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

extern kern_return_t mach_vm_region(mach_port_t, mach_vm_address_t *, mach_vm_size_t *, vm_region_flavor_t, vm_region_info_t, mach_msg_type_number_t *, mach_port_t *);
extern kern_return_t mach_vm_region_recurse(mach_port_t, mach_vm_address_t *, mach_vm_size_t *, natural_t *, vm_region_recurse_info_t, mach_msg_type_number_t *);

static char name[32];
static int page;
static int check(int r) {
	if (r < 0) { perror("shmstate"); exit(1); }
	return r;
}
static int result(int r) { return r < 0 ? errno : 0; }
static void info(const char *label, volatile char *ptr, int n) {
	char bits[3] = {0};
	check(mincore((void *)ptr, n*page, bits));
	mach_vm_address_t addr = (mach_vm_address_t)ptr;
	mach_vm_size_t size;
	natural_t depth = 0;
	mach_msg_type_number_t words = VM_REGION_SUBMAP_INFO_COUNT_64;
	vm_region_submap_info_data_64_t r = {0};
	if (mach_vm_region_recurse(mach_task_self(), &addr, &size, &depth, (vm_region_recurse_info_t)&r, &words)) exit(2);
	vm_region_top_info_data_t t = {0};
	words = VM_REGION_TOP_INFO_COUNT;
	mach_port_t obj;
	if (mach_vm_region(mach_task_self(), &addr, &size, VM_REGION_TOP_INFO, (vm_region_info_t)&t, &words, &obj)) exit(3);
	printf("%s %02x%02x%02x prot%d/%d inherit%d off%llu mode%d refs%d resident%d dirty%d top%d/%d/%d/%d\n",
		label, (unsigned char)bits[0], (unsigned char)bits[1], (unsigned char)bits[2], r.protection, r.max_protection, r.inheritance, r.offset,
		r.share_mode, r.ref_count, r.pages_resident, r.pages_dirtied, t.share_mode, t.ref_count,
		t.private_pages_resident, t.shared_pages_resident);
}
// Check the syscall separately from the library wrapper.
static int raw(int flags) {
	register long x0 asm("x0") = (long)name, x1 asm("x1") = flags;
	register long x2 asm("x2") = 0600, x16 asm("x16") = 266;
	unsigned carry;
	asm volatile("svc #0x80\n cset %w1, cs" : "+r"(x0), "=r"(carry), "+r"(x1)
	             : "r"(x2), "r"(x16) : "cc", "memory");
	if (!carry) close((int)x0);
	return carry ? (int)x0 : 0;
}
static void opens(int mode) {
	int f = check(shm_open(name, O_CREAT|O_EXCL|O_RDWR, mode));
	struct stat st;
	check(fstat(f, &st));
	printf("mode%o got%o", mode, st.st_mode);
	for (int sized = 0; sized < 2; sized++) {
		if (sized) check(ftruncate(f, 0));
		printf(" sized%d", sized);
		int flags[] = {O_RDONLY,O_WRONLY,O_RDWR,O_TRUNC,O_TRUNC|O_WRONLY,O_TRUNC|O_RDWR,O_CREAT|O_EXCL|O_TRUNC,O_CREAT|O_EXCL};
		for (int i = 0; i < sizeof flags/sizeof *flags; i++) {
			int other = shm_open(name, flags[i], 0);
			printf(" %d", result(other));
			if (other >= 0) close(other);
		}
	}
	printf(" unlink%d\n", result(shm_unlink(name)));
	close(f);
}
static void sems(int mode) {
	sem_t *s = sem_open(name, O_CREAT|O_EXCL, mode, 1);
	if (s == SEM_FAILED) exit(7);
	printf("sem%o", mode);
	for (int i = 0; i <= 3; i++) {
		sem_t *other = sem_open(name, i);
		printf(" %d", other == SEM_FAILED ? errno : 0);
		if (other != SEM_FAILED) check(sem_close(other));
	}
	check(sem_close(s));
	check(sem_unlink(name));
	printf(" gone%d\n", result(sem_unlink(name)));
}
int main(void) {
	snprintf(name, sizeof name, "/ipsw-shm-%d", getpid());
	page = getpagesize();
	umask(077);
	int modes[] = {0, 0200, 0400, 0600, 0060, 0006, 0420, 0777};
	for (int i = 0; i < sizeof modes/sizeof *modes; i++) opens(modes[i]);
	int smodes[] = {0,0200,0400,0600,0060,0420,0601,0602,0603};
	for (int i = 0; i < sizeof smodes/sizeof *smodes; i++) sems(smodes[i]);
	printf("missing write%d invalid%d\n", raw(O_WRONLY), raw(3));
	int f = check(shm_open(name, O_CREAT|O_EXCL|O_TRUNC|O_RDWR, 0600));
	int ro = check(shm_open(name, O_RDONLY|O_TRUNC, 0));
	printf("raw write%d invalid%d excl%d\n", raw(O_WRONLY), raw(3), raw(O_CREAT|O_EXCL|O_WRONLY));
	printf("negative%d\n", result(ftruncate(ro, -1)));
	check(ftruncate(ro, 3*page));
	int fds[] = {ro,f};
	for (int i = 0; i < 2; i++) {
		for (int prot = 0; prot < 8; prot++) {
			void *p = mmap(NULL, page, prot, MAP_SHARED, fds[i], 0);
			printf("fd%d prot%d result%d\n", i, prot, p == MAP_FAILED ? errno : 0);
			if (p != MAP_FAILED) {
				if (prot == PROT_EXEC || prot == PROT_WRITE)
					info(prot == PROT_EXEC ? "exec" : "write", p, 1);
				check(munmap(p, page));
			}
		}
	}
	volatile char *all = mmap(NULL, 3*page, PROT_READ|PROT_WRITE, MAP_SHARED, f, 0);
	if (all == MAP_FAILED) return 4;
	info("fresh", all, 3);
	volatile char *mid = mmap(NULL, page, PROT_READ, MAP_SHARED, ro, page);
	if (mid == MAP_FAILED) return 5;
	info("alias", mid, 1);
	(void)*mid;
	info("read", all, 3);
	all[page] = 7;
	all[2*page] = 9;
	info("write", all, 3);
	info("other", mid, 1);
	printf("exec%d\n", result(mprotect((void *)mid, page, PROT_READ|PROT_EXEC)));
	close(ro); close(f);
	info("named", all, 3);
	check(shm_unlink(name));
	info("closed", all, 3);
	check(munmap((void *)all, 3*page));
	info("last", mid, 1);
	check(munmap((void *)mid, page));
	f = check(shm_open(name, O_CREAT|O_EXCL|O_RDWR, 0600));
	check(shm_unlink(name));
	off_t high = (1LL<<30) + page;
	check(ftruncate(f, high+1));
	struct stat st;
	check(fstat(f, &st));
	volatile char *tail = mmap(NULL, page, PROT_READ|PROT_WRITE, MAP_SHARED, f, high);
	volatile char *again = mmap(NULL, page, PROT_READ, MAP_SHARED, f, high);
	if (tail == MAP_FAILED || again == MAP_FAILED) return 6;
	tail[page-1] = 37;
	printf("large %lld repeat%d value%d\n", st.st_size, result(ftruncate(f, 0)), again[page-1]);
	close(f);
}
