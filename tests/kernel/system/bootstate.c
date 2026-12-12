// Read-only, including on the host. Do not set either reboot indicator.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>

static int state(const char *name) {
	int mib[CTL_MAXNAME + 2] = {0, 4}, value;
	size_t len = CTL_MAXNAME, n = sizeof value;
	unsigned fmt[16];
	size_t size = sizeof fmt;
	if (sysctlnametomib(name, mib + 2, &len) ||
	    sysctl(mib, len + 2, fmt, &size, NULL, 0) ||
	    sysctl(mib + 2, len, &value, &n, NULL, 0) || n != sizeof value) return 1;
	printf("%s: %x %s %d\n", name, fmt[0], (char *)(fmt + 1), value);
	return 0;
}

int main(void) {
	if (state("kern.willshutdown") || state("kern.willuserspacereboot")) return 1;
	int mib[] = {CTL_KERN, KERN_HOSTNAME};
	char full[256], part[4];
	size_t len = sizeof full;
	if (sysctl(mib, 2, full, &len, NULL, 0)) return 2;
	for (size_t room = 0; room < sizeof part; room++) {
		memset(part, '#', sizeof part);
		size_t n = room;
		int r = sysctl(mib, 2, part, &n, NULL, 0);
		printf("hostname %zu: errno %d length %zu prefix %d guard %d\n", room, r ? errno : 0, n,
		       n && n <= sizeof part && !memcmp(part, full, n-1) && !part[n-1], part[room] == '#');
	}
	return 0;
}
