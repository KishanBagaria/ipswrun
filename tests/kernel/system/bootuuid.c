// What a Mac's kernel says it was started from (kern.bootuuid, kern.apfsprebootuuid): the
// group of volumes the system is of, which is the number of its data volume.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <uuid/uuid.h>
int main(void) {
	struct { u_int32_t len; uuid_t id; } __attribute__((packed)) got;
	struct attrlist want = {.bitmapcount = ATTR_BIT_MAP_COUNT, .volattr = ATTR_VOL_INFO | ATTR_VOL_UUID};
	uuid_string_t data = "";
	if (getattrlist("/System/Volumes/Data", &want, &got, sizeof got, 0)) printf("the data volume: errno %d\n", errno);
	else uuid_unparse_upper(got.id, data);
	const char *names[] = {"kern.bootuuid", "kern.apfsprebootuuid"};
	for (int i = 0; i < 2; i++) {
		int mib[16], q[18]; size_t n = 14; unsigned char fmt[64] = {0}; size_t fl = sizeof fmt;
		if (sysctlnametomib(names[i], mib, &n)) { printf("%s: no (errno %d)\n", names[i], errno); continue; }
		q[0] = 0; q[1] = 4; memcpy(q + 2, mib, n * sizeof(int));
		int r = sysctl(q, (u_int)n + 2, fmt, &fl, 0, 0);
		char v[128] = ""; size_t vl = sizeof v; int g = sysctlbyname(names[i], v, &vl, 0, 0);
		size_t need = 0; sysctlbyname(names[i], 0, &need, 0, 0);
		char small[8]; size_t sl = sizeof small; int sg = sysctlbyname(names[i], small, &sl, 0, 0); int se = sg ? errno : 0;
		int w = sysctlbyname(names[i], 0, 0, "x", 2); int we = w ? errno : 0;
		printf("%s: %zu numbers, kind %#x of %s (%d), read %d of %zu bytes, %zu to be had, the data volume's %s, too small %d errno %d leaves %zu, written %d errno %d\n",
			names[i], n, *(unsigned *)fmt, fmt + 4, r, g, vl, need, !strcmp(v, data) ? "yes" : "no", sg, se, sl, w, we);
	}
	return 0;
}
