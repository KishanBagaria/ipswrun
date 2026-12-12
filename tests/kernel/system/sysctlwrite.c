// Compare unprivileged writes through both interfaces. Supply only the
// current value, and never run the probe as root.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int check(const char *name) {
	int mib[CTL_MAXNAME + 1];
	size_t count = CTL_MAXNAME;
	char value[512], out[512];
	size_t size = sizeof value;
	if (sysctlbyname(name, value, &size, NULL, 0) || sysctlnametomib(name, mib, &count))
		return 1;
	for (int numeric = 0; numeric < 2; numeric++) {
		memset(out, 0x55, sizeof out);
		size_t len = sizeof out;
		int rc = numeric ? sysctl(mib, count, out, &len, value, size)
		                 : sysctlbyname(name, out, &len, value, size);
		if (rc != -1 || errno != EPERM || len != sizeof out || out[0] != 0x55)
			return 2;
		rc = numeric ? sysctl(mib, count, out, &len, value, 0)
		             : sysctlbyname(name, out, &len, value, 0);
		if (rc || len != size || memcmp(out, value, size))
			return 3;
	}
	mib[count] = 0;
	if (sysctl(mib, count + 1, NULL, NULL, value, size) != -1 || errno != EISDIR)
		return 4;
	return 0;
}

int main(void) {
	if (!geteuid()) return 1;
	const char *names[] = {"kern.hostname", "kern.hostid", "kern.wq_max_threads", "kern.ostype", "kern.osversion"};
	int failed = 0;
	for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
		int result = check(names[i]);
		printf("%s: %d\n", names[i], result);
		failed |= result;
	}
	int arg = 0;
	if (sysctlbyname("kern.ipswrun_absent", NULL, NULL, &arg, sizeof arg) != -1 || errno != ENOENT)
		return 5;
	int nodes[][3] = {{0, 1, 1}, {0, 4, 1}, {CTL_KERN, KERN_PROCARGS2, getpid()}};
	for (size_t i = 0; i < sizeof nodes / sizeof *nodes; i++) {
		if (sysctl(nodes[i], 3, NULL, NULL, &arg, sizeof arg) != -1 || errno != EPERM)
			return 6 + i;
	}
	return failed;
}
