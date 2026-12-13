// Compare lsvfs's registrations with this machine's own mounts.
// clang -o vfstable tests/survey/vfstable.c && ./vfstable
// ipswrun 27.2.1 tests/survey/vfstable.c
// macOS 27.2.1, native and Macmini9,1: max=30 types=9 mismatches=0.
// Mount counts vary. Count by type number, since lifs occurs twice.
#include <errno.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/sysctl.h>

int main(void) {
	struct statfs *mounts;
	int count = getmntinfo(&mounts, MNT_NOWAIT);
	if (count <= 0) return 1;
	int max, mib[CTL_MAXNAME];
	size_t size = sizeof max, n = CTL_MAXNAME;
	if (sysctlbyname("vfs.generic.maxtypenum", &max, &size, NULL, 0) || size != sizeof max) return 2;
	if (sysctlnametomib("vfs.generic.conf", mib, &n) || n != 3 ||
	    mib[0] != CTL_VFS || mib[1] != VFS_GENERIC || mib[2] != VFS_CONF) return 3;

	int types = 0, covered = 0, mismatches = 0;
	for (int i = 0; i < max; i++) {
		struct vfsconf fs;
		mib[n] = i;
		size = sizeof fs;
		if (sysctl(mib, n + 1, &fs, &size, NULL, 0)) {
			if (errno == ENOTSUP) continue;
			return 4;
		}
		if (size != sizeof fs || fs.vfc_typenum != i ||
		    fs.vfc_reserved1 || fs.vfc_reserved2 || fs.vfc_reserved3) return 5;
		int refs = 0;
		for (int j = 0; j < count; j++) refs += mounts[j].f_type == (unsigned)i;
		printf("%2d %-16.*s flags=%08x refs=%d mounts=%d\n",
		       i, MFSNAMELEN, fs.vfc_name, fs.vfc_flags, fs.vfc_refcount, refs);
		types++;
		covered += refs;
		if (refs != fs.vfc_refcount) mismatches++;
	}
	printf("max=%d types=%d mismatches=%d covered=%d/%d\n", max, types, mismatches, covered, count);
	return mismatches || covered != count;
}
