// Guest only. XNU mount_common chooses the current mount's filesystem,
// even for an unknown type. Never run updates against native mount points.
#include <errno.h>
#include <TargetConditionals.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static void check(const char *path, int flags) {
	errno = 0;
	int result = syscall(167, "absentfs", path, flags | MNT_UPDATE, NULL);
	printf("%s %#x result %d errno %d\n", path, flags, result, errno);
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only") || !geteuid() || access("/emu/guest", F_OK)) return 1;
	check("/usr/lib", MNT_RELOAD);
	check("/dev", MNT_RELOAD | MNT_RDONLY);
	check("/dev", 0);
	check("/", MNT_RDONLY | MNT_CPROTECT);
#if TARGET_OS_OSX
	check("/System/Volumes/Data", MNT_RELOAD);
	check("/System/Volumes/Data", 0);
	check("/System/Volumes/Data", MNT_CPROTECT);
#endif
	return 0;
}
