// vfs.generic.apfs.rosp, APFS's "Is System Partition Read-only?", which Spotlight's server asks as it starts.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>

#define NAME "vfs.generic.apfs.rosp"

static void say(const char *what, int r, size_t len, int value) {
	printf("%s: %d errno %d length %zu value %d\n", what, r, r ? errno : 0, len, value);
}

int main(void) {
	for (size_t room = 2; room <= 8; room *= 2) {
		int value[2] = {-1, -1};
		size_t len = room;
		char what[32];
		snprintf(what, sizeof what, "read into %zu", room);
		int r = sysctlbyname(NAME, value, &len, NULL, 0);
		say(what, r, len, r ? 0 : value[0]);
	}
	size_t len = 0;
	int r = sysctlbyname(NAME, NULL, &len, NULL, 0);
	say("length", r, len, 0);

	int mib[CTL_MAXNAME + 2] = {0, 4};
	size_t count = CTL_MAXNAME;
	r = sysctlnametomib(NAME, mib + 2, &count);
	printf("numbers: %d errno %d\n", r, r ? errno : 0);
	if (!r) {
		struct { unsigned kind; char format[60]; } is = {0};
		len = sizeof is;
		r = sysctl(mib, (unsigned)count + 2, &is, &len, NULL, 0);
		printf("format: %d kind %#x %s\n", r, is.kind, is.format);
		int value = -1;
		len = sizeof value;
		r = sysctl(mib + 2, (unsigned)count, &value, &len, NULL, 0);
		say("read by numbers", r, len, value);
	}
	int same = 2;
	r = sysctlbyname(NAME, NULL, NULL, &same, sizeof same);
	printf("write: %d errno %d\n", r, r ? errno : 0);
	return 0;
}
