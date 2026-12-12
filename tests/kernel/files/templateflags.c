// Compare file flags by both metadata APIs on paths seeded from the release.
#include <TargetConditionals.h>
#include <errno.h>
#include <stdio.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
	const char *paths[] = {
		"/usr/lib/dyld", "/private/var", "/private/var/db", "/private/var/tmp",
#if TARGET_OS_OSX
		"/private", "/Library", "/Library/Apple", "/Volumes",
		"/private/etc/group", "/private/etc/passwd", "/private/etc/hosts",
#else
		"/private/var/OOPJit/anchor", "/private/var/db/DarwinDirectory/local/recordStore.data",
#endif
	};
	struct attrlist a = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_FLAGS};
	for (size_t i = 0; i < sizeof paths / sizeof *paths; i++) {
		struct stat st;
		struct { uint32_t size, flags; } attrs;
		if (lstat(paths[i], &st)) {
			printf("%s: errno %d\n", paths[i], errno);
			continue;
		}
		if (getattrlist(paths[i], &a, &attrs, sizeof attrs, FSOPT_NOFOLLOW) ||
		    attrs.size != sizeof attrs || attrs.flags != st.st_flags) return 1;
		printf("%s: %#x\n", paths[i], st.st_flags);
	}
	return 0;
}
