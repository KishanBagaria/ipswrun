// Compare /dev in all three mount lists with statfs of the same path.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

int main(void) {
	struct statfs mounts[2], dev;
	if (statfs("/dev", &dev)) return 1;
	int n = getfsstat(mounts, sizeof mounts, MNT_NOWAIT);
	printf("modern %d: %s %s type %s source %s same id %d flags %d\n", n,
	       mounts[0].f_mntonname, mounts[1].f_mntonname, mounts[1].f_fstypename, mounts[1].f_mntfromname,
	       !memcmp(&dev.f_fsid, &mounts[1].f_fsid, sizeof dev.f_fsid), dev.f_flags == mounts[1].f_flags);
	unsigned char old[2][336] = {0}, labelled[2][336] = {0};
	int a = syscall(18, old, sizeof old, MNT_NOWAIT);
	char names[2][8] = {"*", "*"};
	struct label {size_t len; char *text;} labels[] = {{8,names[0]}, {8,names[1]}};
	struct label *ptrs[] = {labels, labels+1};
	int b = syscall(426, labelled, sizeof labelled, ptrs, sizeof ptrs, MNT_NOWAIT);
	printf("legacy %d: %s %s labelled %d: %s %s labels [%s][%s]\n",
	       a, old[0]+119, old[1]+119, b, labelled[0]+119, labelled[1]+119, names[0], names[1]);
	memset(labelled, 0, sizeof labelled);
	strcpy(names[0], "*");
	strcpy(names[1], "bad");
	errno = 0;
	b = syscall(426, labelled, sizeof labelled, ptrs, sizeof ptrs, MNT_NOWAIT);
	printf("second error %d/%d: %s %s labels [%s][%s]\n", b, errno, labelled[0]+119, labelled[1]+119, names[0], names[1]);
	return 0;
}
