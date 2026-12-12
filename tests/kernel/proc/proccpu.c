// The sysctl.proc_cputype node accepts an optional process ID.
#include <errno.h>
#include <stdio.h>
#include <sys/sysctl.h>
#include <unistd.h>

static void probe(const char *name) {
	int mib[CTL_MAXNAME] = {0, 4};
	size_t n = CTL_MAXNAME - 4;
	if (sysctlnametomib(name, mib + 2, &n)) {
		printf("%s lookup %d\n", name, errno);
		return;
	}
	struct {
		unsigned kind;
		char format[32];
	} fmt = {0};
	size_t len = sizeof fmt;
	if (sysctl(mib, n + 2, &fmt, &len, NULL, 0)) printf("format error %d\n", errno);
	else printf("%s format %x %s\n", name, fmt.kind, fmt.format);
	int ids[] = {getpid(), getpid(), 0, 1, -1, getpid(), getpid()};
	for (int i = 0; i < 7; ++i) {
		mib[2+n] = ids[i];
		mib[3+n] = 1;
		int result = -1;
		len = i == 6 ? 3 : sizeof result;
		errno = 0;
		int rc = sysctl(mib+2, n + (i == 0 ? 0 : i == 5 ? 2 : 1), &result, &len, NULL, 0);
		printf("%d: %d %d %zu %x\n", i, rc, errno, len, result);
	}
}

int main(void) {
	probe("sysctl.proc_cputype");
	probe("sysctl.proc_native");
	return 0;
}
