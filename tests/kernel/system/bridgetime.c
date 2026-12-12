// Compare bridge conversion parameters with the raw 64-bit syscall.
#include <errno.h>
#include <mach/mach_time.h>
#include <stdio.h>
#include <sys/sysctl.h>

static void stamp(const char *what, uint64_t local) {
	register uint64_t x0 asm("x0") = local, x16 asm("x16") = 531;
	unsigned carry;
	asm volatile("svc #0x80\n cset %w1, cs" : "+r"(x0), "=r"(carry) : "r"(x16) : "x1","cc","memory");
	printf("%s: %llu carry %u\n", what, x0, carry);
}

int main(void) {
	stamp("zero", 0);
	stamp("one", 1);
	stamp("now", mach_absolute_time());
	stamp("max", UINT64_MAX);
	const char *name = "machdep.remotetime.conversion_params";
	unsigned char data[128];
	int mib[CTL_MAXNAME+2] = {0,4};
	size_t len = CTL_MAXNAME;
	if (sysctlnametomib(name, mib+2, &len)) return 1;
	size_t size = sizeof data;
	if (sysctl(mib, len+2, data, &size, NULL, 0)) return 2;
	printf("format %x %s\n", *(unsigned *)data, data+4);
	int r = sysctlbyname(name, NULL, NULL, data, 1);
	printf("write %d/%d\n", r, r == -1 ? errno : 0);
	size_t sizes[] = {0, 1, 8, sizeof data};
	for (int i = 0; i < 4; i++) {
		size_t n = sizes[i];
		errno = 0;
		int r = sysctlbyname(name, i ? data : NULL, &n, NULL, 0);
		printf("params %zu: %d errno %d length %zu", sizes[i], r, errno, n);
		if (i && !r) for (size_t j = 0; j < n; j++) printf(" %02x", data[j]);
		puts("");
	}
	return 0;
}
