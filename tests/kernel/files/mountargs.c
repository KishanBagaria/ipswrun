// Use an absent filesystem type or an invalid target, never a mountable pair.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/mount.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

struct label { size_t size; const char *text; };

#define CHECK(name, ...) do { errno = 0; int r = syscall(__VA_ARGS__); printf("%s: %d %d\n", name, r, errno); } while (0)

int main(void) {
	const char *type = "absentfs";
	const char *missing = "/missing-mount-target";
	int dir = open("/usr/lib", O_RDONLY), root = open("/", O_RDONLY);
	int fds[2];
	if (dir < 0 || root < 0 || pipe(fds))
		return 1;
	CHECK("null type", 167, NULL, missing, 0, NULL);
	CHECK("long type", 167, "1234567890123456", missing, 0, NULL);
	CHECK("15 bytes", 167, "123456789012345", missing, 0, NULL);
	CHECK("14 bytes", 167, "12345678901234", missing, 0, NULL);
	CHECK("null path", 167, type, NULL, 0, NULL);
	CHECK("directory", 167, type, "/usr/lib", 0, NULL);
	CHECK("file", 167, type, "/dev/null", 0, NULL);
	CHECK("empty type", 167, "", "/usr/lib", 0, NULL);
	CHECK("union", 167, type, "/usr/lib", MNT_UNION, NULL);
	CHECK("update non-root", 167, type, "/usr/lib", MNT_UPDATE, NULL);
	CHECK("follow", 167, type, "/tmp", MNT_NOFOLLOW, NULL);
	CHECK("apfs missing", 167, "apfs", missing, 0, NULL);
	CHECK("bad label missing", 424, type, missing, 0, NULL, (void *)1);
	CHECK("bad label", 424, type, "/usr/lib", 0, NULL, (void *)1);
	CHECK("short label", 424, type, "/usr/lib", 0, NULL, (&(struct label){1, ""}));
	CHECK("long label", 424, type, "/usr/lib", 0, NULL, (&(struct label){2, "abc"}));
	CHECK("label", 424, type, "/usr/lib", 0, NULL, (&(struct label){8, "abc"}));
	CHECK("bad descriptor", 526, type, -1, 0, NULL);
	CHECK("bad type", 526, NULL, -1, 0, NULL);
	CHECK("union descriptor", 526, NULL, -1, MNT_UNION, NULL);
	CHECK("root flag", 526, NULL, -1, MNT_ROOTFS, NULL);
	CHECK("pipe", 526, type, fds[0], 0, NULL);
	CHECK("root descriptor", 526, type, root, 0, NULL);
	CHECK("directory descriptor", 526, type, dir, 0, NULL);
	return 0;
}
