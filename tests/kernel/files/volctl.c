// Requests of a volume that mds makes of each it indexes, as it makes them: 'X' 2, which no file
// system takes, then APFS's 'J' 13, which says of each of some files' numbers whether the caller
// may have it so (as access does), and 'J' 10, which says of a file's number the number of the
// link before it of the same file. As root, and then as a user. Run as root.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int fsctl(const char *, unsigned long, void *, unsigned int);

static const char *vols[] = {"/", "/System/Volumes/Data", "/System/Volumes/Preboot"};

static void x2(const char *who, const char *path) {
	uint64_t a = 0, b = 0;
	unsigned char req[48] = {0};
	uint32_t four = 4, one = 1;
	uint64_t pa = (uintptr_t)&a, pb = (uintptr_t)&b;
	memcpy(req, &four, 4);
	memcpy(req + 4, &one, 4);
	memcpy(req + 16, &pa, 8);
	memcpy(req + 40, &pb, 8);
	errno = 0;
	int r = fsctl(path, 0x80305802, req, 0);
	printf("%s: 'X' 2 of %s: %d errno %d\n", who, path, r, r ? errno : 0);
}

int main(void) {
	for (int i = 0; i < 3; i++)
		x2("root", vols[i]);
	if (setgid(20) != 0 || setuid(501) != 0) {
		printf("setuid: errno %d\n", errno);
		return 1;
	}
	for (int i = 0; i < 2; i++)
		x2("user", vols[i]);
	return 0;
}
