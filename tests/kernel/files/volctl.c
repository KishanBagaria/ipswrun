// Requests of a volume that mds makes of each it indexes, as it makes them: 'X' 2, which no file
// system takes, then APFS's 'J' 13, which says of each of some files' numbers whether the caller
// may have it so (as access does), and 'J' 10, which says of a file's number the number of the
// link before it of the same file. As root, and then as a user in staff alone. Run as root.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <grp.h>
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

static uint64_t number(const char *path) {
	struct stat st;
	return lstat(path, &st) == 0 ? st.st_ino : 0;
}

// j13 asks of one number, or of count numbers each that one, what mode says.
static void j13(const char *who, const char *path, const char *what, uint64_t id, uint64_t mode, uint32_t count) {
	static uint64_t ids[2000];
	unsigned char out[4];
	unsigned char req[40] = {0};
	for (uint32_t i = 0; i < count && i < 2000; i++)
		ids[i] = id;
	memset(out, 0xee, sizeof out);
	uint64_t pi = (uintptr_t)ids, po = (uintptr_t)out;
	memcpy(req, &count, 4);
	memcpy(req + 8, &pi, 8);
	memcpy(req + 16, &po, 8);
	memcpy(req + 32, &mode, 8);
	errno = 0;
	int r = fsctl(path, 0x80284a0d, req, 0);
	printf("%s: 'J' 13 of %s, %s, mode %llu, %u of it: %d errno %d, says %d\n", who, strncmp(path, "/private/tmp/", 13) ? path : "it", what, (unsigned long long)mode, count, r, r ? errno : 0, out[0] == 0xee ? -1 : out[0]);
}

static void users(const char *who, const char *file) {
	j13(who, "/System/Volumes/Data", "the file made", number(file), 4, 1);
	j13(who, "/System/Volumes/Data", "the file made", number(file), 1, 1);
	j13(who, file, "the file made, by its own path", number(file), 0, 1);
	j13(who, "/System/Volumes/Data", "/private/etc/hosts", number("/private/etc/hosts"), 4, 1);
	j13(who, "/System/Volumes/Data", "/private/etc/sudoers", number("/private/etc/sudoers"), 4, 1);
	j13(who, "/System/Volumes/Data", "/private/var/root", number("/private/var/root"), 4, 1);
}

int main(void) {
	char file[64];
	snprintf(file, sizeof file, "/private/tmp/volctl.%d", getpid());
	int fd = open(file, O_CREAT | O_WRONLY, 0600);
	close(fd);
	for (int i = 0; i < 3; i++)
		x2("root", vols[i]);
	for (int i = 0; i < 3; i++) {
		j13("root", vols[i], "number 0, as mds asks", 0, 4, 1);
		j13("root", vols[i], "the root", 2, 4, 1);
	}
	j13("root", "/", "none of them", 0, 4, 0);
	j13("root", "/", "too many", 0, 4, 1025);
	j13("root", "/System/Volumes/Data", "a number of no file", 0x7fffffff00ULL, 4, 1);
	j13("root", "/", "a file of the data volume", number(file), 4, 1);
	j13("root", "/", "/bin/ls", number("/bin/ls"), 1, 1);
	users("root", file);
	gid_t staff = 20;
	if (setgroups(1, &staff) != 0 || setgid(20) != 0 || setuid(501) != 0) {
		printf("setuid: errno %d\n", errno);
		return 1;
	}
	for (int i = 0; i < 2; i++)
		x2("user", vols[i]);
	j13("user", "/", "number 0, as mds asks", 0, 4, 1);
	users("user", file);
	return 0;
}
