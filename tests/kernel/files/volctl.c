// Requests of a volume that mds makes of each it indexes, as it makes them: 'X' 2, which no file
// system takes, then APFS's 'J' 13, which says of each of some files' numbers whether the caller
// may have it so (as access does), and 'J' 10, which says of a file's number the number of the
// link before it of the same file. As root, and then as a user in staff alone, by paths and by
// open files. Run as root.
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
int ffsctl(int, unsigned long, void *, unsigned int);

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

// byfd asks 'J' 13 of one number, to read, by an open file.
static void byfd(const char *who, int fd, const char *what, uint64_t id) {
	unsigned char out = 0xee, req[40] = {0};
	uint32_t count = 1;
	uint64_t pi = (uintptr_t)&id, po = (uintptr_t)&out, mode = 4;
	memcpy(req, &count, 4);
	memcpy(req + 8, &pi, 8);
	memcpy(req + 16, &po, 8);
	memcpy(req + 32, &mode, 8);
	errno = 0;
	int r = ffsctl(fd, 0x80284a0d, req, 0);
	printf("%s: 'J' 13 by an open file, %s: %d errno %d, says %d\n", who, what, r, r ? errno : 0, out == 0xee ? -1 : out);
}

// mapped asks of /private/etc/hosts, /private/var/root and /private/etc/sudoers, to read, with a
// map of size bytes at where (or none), and says which folders the map marks as passed.
static void mapped(const char *who, const char *what, uint32_t size, int none, uint64_t mode) {
	static unsigned char map[64];
	uint64_t ids[3] = {number("/private/etc/hosts"), number("/private/var/root"), number("/private/etc/sudoers")};
	unsigned char out[3] = {0xee, 0xee, 0xee};
	unsigned char req[40] = {0};
	uint32_t count = 3;
	uint64_t pi = (uintptr_t)ids, po = (uintptr_t)out, pm = none ? 0 : (uintptr_t)map;
	memset(map, 0xff, sizeof map);
	memcpy(req, &count, 4);
	memcpy(req + 4, &size, 4);
	memcpy(req + 8, &pi, 8);
	memcpy(req + 16, &po, 8);
	memcpy(req + 24, &pm, 8);
	memcpy(req + 32, &mode, 8);
	errno = 0;
	int r = fsctl("/System/Volumes/Data", 0x80284a0d, req, 0);
	printf("%s: 'J' 13 with %s: %d errno %d, says %d %d %d", who, what, r, r ? errno : 0, out[0], out[1], out[2]);
	if (r != 0 || size > sizeof map) {
		printf("\n");
		return;
	}
	const char *dirs[] = {"/private", "/private/etc", "/private/var"};
	int marked = 0, of = 0;
	for (int i = 0; i < 3; i++) {
		uint64_t bit = number(dirs[i]) % (size * 8);
		if (map[bit / 8] & (1 << (bit % 8))) {
			printf(", marks %s", dirs[i]);
			marked |= 1 << i;
		}
	}
	for (uint32_t i = 0; i < size * 8; i++)
		if (map[i / 8] & (1 << (i % 8)))
			of++;
	for (int i = 0; i < 3; i++) {
		uint64_t bit = number(dirs[i]) % (size * 8);
		for (int j = 0; j < i; j++)
			if ((marked & (1 << j)) && number(dirs[j]) % (size * 8) == bit)
				bit = ~0ULL;
		if ((marked & (1 << i)) && bit != ~0ULL)
			of--;
	}
	printf(", and %d bits else\n", of);
}

// j10 asks of a number the number of the link before it of the same file, and says it as 0 or
// another number.
static void j10(const char *who, const char *path, const char *what, uint64_t id) {
	uint64_t v = id;
	errno = 0;
	int r = fsctl(path, 0xc0084a0a, &v, 0);
	printf("%s: 'J' 10 of %s, %s: %d errno %d, says %s\n", who, strncmp(path, "/private/tmp/", 13) ? path : "it", what, r, r ? errno : 0, v == id ? "it again" : v == 0 ? "0" : "another");
}

// j10with asks 'J' 10 of the root with no data, or with options.
static void j10with(const char *path, const char *what, int none, unsigned options) {
	uint64_t v = 2;
	errno = 0;
	int r = fsctl(path, 0xc0084a0a, none ? NULL : &v, options);
	printf("root: 'J' 10 of %s, the root, %s: %d errno %d\n", path, what, r, r ? errno : 0);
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
	for (int i = 0; i < 3; i++)
		j13("root", vols[i], "number 3", 3, 4, 1);
	// A file anyone may read in a folder of root's that only root may search.
	char shut[80], shutfile[96];
	snprintf(shut, sizeof shut, "%s.d", file);
	snprintf(shutfile, sizeof shutfile, "%s/f", shut);
	mkdir(shut, 0700);
	close(open(shutfile, O_CREAT | O_WRONLY, 0644));
	uint64_t shutnumber = number(shutfile);
	mapped("root", "a map of 16 bytes", 16, 0, 4);
	mapped("root", "a map of 1 byte", 1, 0, 4);
	mapped("root", "a size and no map", 16, 1, 4);
	mapped("root", "a map and the mode's top bit", 16, 0, 0x80000004ULL);
	char link[80];
	snprintf(link, sizeof link, "%s.link", file);
	symlink(file, link);
	j10("root", "/", "the root", 2);
	j10("root", "/", "/bin/ls", number("/bin/ls"));
	j10("root", "/", "a file of the data volume", number(file));
	j10("root", "/System/Volumes/Data", "the root", 2);
	j10("root", "/System/Volumes/Data", "the file made", number(file));
	j10("root", "/System/Volumes/Data", "a link", number(link));
	j10("root", "/System/Volumes/Data", "/private/var", number("/private/var"));
	j10("root", "/System/Volumes/Data", "number 0", 0);
	j10("root", "/System/Volumes/Data", "number 1", 1);
	j10("root", "/System/Volumes/Data", "a number of no file", 0x7fffffff00ULL);
	j10("root", "/System/Volumes/Preboot", "the root", 2);
	j10("root", file, "the file made, by its own path", number(file));
	j10("root", "/private/tmp", "the file made, by its folder", number(file));
	j10("root", "/dev", "the root", 2);
	for (int i = 0; i < 3; i++)
		j10("root", vols[i], "number 3", 3);
	j10with("/dev", "no data", 1, 0);
	j10with("/dev", "options 1", 0, 1);
	j10with("/System/Volumes/Data", "no data", 1, 0);
	// A symbolic link and a FIFO of two names each.
	char twice[96], fifo[96], fifo2[96];
	snprintf(twice, sizeof twice, "%s.link2", file);
	snprintf(fifo, sizeof fifo, "%s.fifo", file);
	snprintf(fifo2, sizeof fifo2, "%s.fifo2", file);
	if (linkat(AT_FDCWD, link, AT_FDCWD, twice, 0) == 0)
		j10("root", "/System/Volumes/Data", "a link of two names", number(link));
	if (mkfifo(fifo, 0644) == 0 && linkat(AT_FDCWD, fifo, AT_FDCWD, fifo2, 0) == 0)
		j10("root", "/System/Volumes/Data", "a FIFO of two names", number(fifo));
	unlink(twice);
	unlink(fifo);
	unlink(fifo2);
	unlink(link);
	gid_t staff = 20;
	if (setgroups(1, &staff) != 0 || setgid(20) != 0 || setuid(501) != 0) {
		printf("setuid: errno %d\n", errno);
		return 1;
	}
	for (int i = 0; i < 2; i++)
		x2("user", vols[i]);
	j13("user", "/", "number 0, as mds asks", 0, 4, 1);
	users("user", file);
	for (int i = 0; i < 2; i++)
		j13("user", vols[i], "number 3", 3, 4, 1);
	j13("user", "/System/Volumes/Data", "a file of 644 in a folder of root's of 700", shutnumber, 4, 1);
	// By open files, which are not looked at: its own of mode 000, one unlinked since, and a
	// link opened as itself to a file it may not read.
	char own[64], to[64];
	snprintf(own, sizeof own, "/private/tmp/volctl.own.%d", getpid());
	snprintf(to, sizeof to, "/private/tmp/volctl.to.%d", getpid());
	int ownfd = open(own, O_CREAT | O_RDWR, 0600);
	uint64_t ownnumber = number(own);
	fchmod(ownfd, 0);
	j13("user", own, "its own file of mode 000, by its path", ownnumber, 4, 1);
	byfd("user", ownfd, "its own file of mode 000", ownnumber);
	unlink(own);
	byfd("user", ownfd, "its own file unlinked, number 0", 0);
	symlink("/private/etc/sudoers", to);
	int tofd = open(to, O_RDONLY | O_SYMLINK);
	byfd("user", tofd, "a link to /private/etc/sudoers opened as itself, number 0", 0);
	unlink(to);
	mapped("user", "a map of 16 bytes", 16, 0, 4);
	j10("user", "/", "the root", 2);
	j10("user", "/System/Volumes/Data", "the file made", number(file));
	j10("user", "/private/tmp", "the file made, by its folder", number(file));
	j10("user", "/dev", "the root", 2);
	return 0;
}
