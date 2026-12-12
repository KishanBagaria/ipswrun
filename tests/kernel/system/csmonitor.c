// The kernel reports its code signing monitor as a read-only integer.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>

int main(void) {
	const char *name = "security.codesigning.monitor";
	int mib[CTL_MAXNAME + 2] = {0, 4};
	size_t n = CTL_MAXNAME;
	if (sysctlnametomib(name, mib + 2, &n)) return 1;
	struct { unsigned kind; char type[32]; } format = {0};
	size_t len = sizeof format;
	if (sysctl(mib, n + 2, &format, &len, NULL, 0)) return 2;
	printf("format %#x %s\n", format.kind, format.type);
	size_t need = 0;
	if (sysctlbyname(name, NULL, &need, NULL, 0)) return 3;
	uint32_t values[2] = {0, UINT32_MAX};
	len = sizeof values;
	if (sysctlbyname(name, values, &len, NULL, 0)) return 4;
	printf("monitor %u need %zu read %zu tail %d\n", values[0], need, len, values[1] == UINT32_MAX);
	uint32_t value = 0;
	len = sizeof value;
	if (sysctl(mib + 2, n, &value, &len, NULL, 0)) return 5;
	printf("by number %u read %zu\n", value, len);
	len = 3;
	value = UINT32_MAX;
	int error = sysctlbyname(name, &value, &len, NULL, 0) ? errno : 0;
	printf("short %d read %zu unchanged %d\n", error, len, value == UINT32_MAX);
	return 0;
}
