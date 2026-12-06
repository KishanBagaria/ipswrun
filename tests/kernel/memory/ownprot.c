// What a process's own program is mapped as: each segment as the file says it may be touched,
// and no more than the file says it ever may be. Its code and dyld's are not written, by the
// process or by the kernel for it, and may not be made to be.
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld_images.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern kern_return_t mach_vm_region(vm_map_read_t, mach_vm_address_t *, mach_vm_size_t *, vm_region_flavor_t, vm_region_info_t, mach_msg_type_number_t *, mach_port_t *);
extern const struct mach_header_64 _mh_execute_header;
static int data = 7;
static sigjmp_buf out;
static volatile int got, code;
static void on(int sig, siginfo_t *si, void *ctx) { got = sig; code = si->si_code; siglongjmp(out, 1); }

static void segments(const char *whose, const struct mach_header_64 *mh) {
	const struct load_command *lc = (const void *)(mh + 1);
	long slide = 0;
	for (unsigned i = 0; i < mh->ncmds; i++, lc = (const void *)((const char *)lc + lc->cmdsize)) {
		if (lc->cmd != LC_SEGMENT_64) continue;
		const struct segment_command_64 *sg = (const void *)lc;
		if (!strcmp(sg->segname, "__TEXT")) slide = (long)mh - (long)sg->vmaddr;
	}
	lc = (const void *)(mh + 1);
	for (unsigned i = 0; i < mh->ncmds; i++, lc = (const void *)((const char *)lc + lc->cmdsize)) {
		if (lc->cmd != LC_SEGMENT_64) continue;
		const struct segment_command_64 *sg = (const void *)lc;
		if (!sg->vmsize || !strcmp(sg->segname, "__PAGEZERO")) continue;
		mach_vm_address_t at = sg->vmaddr + slide;
		mach_vm_size_t size = 0;
		vm_region_basic_info_data_64_t info;
		mach_msg_type_number_t n = VM_REGION_BASIC_INFO_COUNT_64;
		mach_port_t obj;
		kern_return_t kr = mach_vm_region(mach_task_self(), &at, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &n, &obj);
		printf("%s %s: the file says %d of %d, flags %#x; mapped %s as %d of %d, inherited %d, shared %d\n", whose, sg->segname, sg->initprot, sg->maxprot, sg->flags,
		       kr ? "not" : at == sg->vmaddr + slide ? "there" : "elsewhere", info.protection, info.max_protection, info.inheritance, info.shared);
	}
}

static void touch(const char *what, void *addr) {
	struct sigaction sa = {.sa_sigaction = on, .sa_flags = SA_SIGINFO};
	sigaction(SIGBUS, &sa, 0);
	sigaction(SIGSEGV, &sa, 0);
	got = 0;
	if (!sigsetjmp(out, 1)) {
		*(volatile char *)addr = *(volatile char *)addr;
		printf("%s: written\n", what);
	} else {
		printf("%s: signal %d code %d\n", what, got, code);
	}
	int fd = open("/etc/passwd", O_RDONLY);
	errno = 0;
	long r = read(fd, addr, 1);
	printf("%s, read into: %ld (errno %d)\n", what, r, errno);
	close(fd);
	size_t pg = getpagesize();
	void *page = (void *)((unsigned long)addr & ~(pg - 1));
	errno = 0;
	r = mprotect(page, pg, PROT_READ | PROT_WRITE);
	printf("%s, to be read and written: %ld (errno %d)\n", what, r, errno);
	errno = 0;
	r = mprotect(page, pg, PROT_READ | PROT_WRITE | PROT_EXEC);
	printf("%s, to be read, written and run: %ld (errno %d)\n", what, r, errno);
}

int main(void) {
	setvbuf(stdout, 0, _IONBF, 0);
	segments("the program's", &_mh_execute_header);
	struct task_dyld_info di;
	mach_msg_type_number_t n = TASK_DYLD_INFO_COUNT;
	task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&di, &n);
	const struct dyld_all_image_infos *all = (const void *)di.all_image_info_addr;
	static const int constant = 5;
	touch("the program's constant", (void *)&constant);
	unsigned long size = 0;
	char *linkedit = (char *)getsegmentdata(&_mh_execute_header, "__LINKEDIT", &size);
	touch("the program's link data", linkedit);
	touch("dyld's code", (void *)all->dyldImageLoadAddress);
	printf("data %d\n", data);
	return 0;
}
