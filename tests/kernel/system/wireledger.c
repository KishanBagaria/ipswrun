// Cross-check user wire nesting, region boundaries and task ledger balances.
#include <errno.h>
#include <mach/mach.h>
extern kern_return_t mach_vm_region_recurse(vm_map_read_t, mach_vm_address_t *, mach_vm_size_t *, natural_t *, vm_region_recurse_info_t, mach_msg_type_number_t *);
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static int page;
static int64_t peak;

static int check(int cmd, int pages) {
	int stride = cmd == 1 ? 6 : 11, n = 5;
	int64_t data[56] = {0};
	data[n * stride] = 123;
	if (syscall(373, cmd, getpid(), data, &n) || n != 5 || data[5 * stride] != 123) return 0;
	int64_t *phys = data + 3 * stride, *wired = data + 4 * stride;
	if (phys[0] <= 0 || phys[0] % page || wired[0] != pages * page) return 0;
	for (int i = 3; i < 5; i++) {
		int64_t *e = data + i * stride;
		if (e[0] != e[1] || e[2] || e[3] != INT64_MAX || e[4] || e[5] <= 0) return 0;
	}
	if (cmd == 4) {
		if (phys[6] < peak || phys[6] < phys[0] || wired[6] != -1) return 0;
		peak = phys[6];
	}
	return 1;
}

static void report(char *p, int pages) {
	mach_vm_address_t addr = (uintptr_t)p;
	mach_vm_size_t size = 0;
	vm_region_submap_info_data_64_t info = {0};
	unsigned depth = 0, count = VM_REGION_SUBMAP_INFO_COUNT_64;
	int r = mach_vm_region_recurse(mach_task_self(), &addr, &size, &depth, (vm_region_recurse_info_t)&info, &count);
	printf("region %d count %d pages %d tag %d ledger %d %d\n", r, info.user_wired_count,
	    info.pages_wired, info.wire_tag, check(1, pages), check(4, pages));
}

#define result(expr) ((expr) ? errno : 0)
int main(void) {
	uint64_t ram, global, user, reserve;
	size_t len = sizeof ram;
	if (sysctlbyname("hw.memsize", &ram, &len, NULL, 0) ||
	    sysctlbyname("vm.global_user_wire_limit", &global, &len, NULL, 0) ||
	    sysctlbyname("vm.user_wire_limit", &user, &len, NULL, 0) ||
	    sysctlbyname("vm.global_no_user_wire_amount", &reserve, &len, NULL, 0)) return 3;
	printf("wire ceilings %d\n", len == 8 && user > 0 && user == global && global + reserve == ram);
	int small = 0;
	len = sizeof small;
	int err = result(sysctlbyname("vm.user_wire_limit", &small, &len, NULL, 0));
	printf("narrow %d preserved %d\n", err, small == 0 && len == sizeof small);
	page = getpagesize();
	char *p = mmap(NULL, 16 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (p == MAP_FAILED) return 1;
	report(p, 0);
	struct rlimit lim = {2 * page, RLIM_INFINITY};
	printf("limit %d\n", result(setrlimit(RLIMIT_MEMLOCK, &lim)));
	printf("too much %d\n", result(mlock(p, 3 * page)));
	printf("first %d\n", result(mlock(p + 1, page)));
	report(p, 2);
	printf("nested %d\n", result(mlock(p, page)));
	report(p, 2);
	printf("release %d\n", result(munlock(p, 2 * page)));
	report(p, 1);
	printf("again %d\n", result(mlock(p + 3 * page, page)));
	report(p + 3 * page, 2);
	if (munmap(p, 16 * page)) return 2;
	printf("unmapped %d %d\n", check(1, 0), check(4, 0));
	printf("hole lock %d\n", result(mlock(p, page)));
	printf("hole unlock %d\n", result(munlock(p, page)));
	return 0;
}
