// Check the directory position before each read, its trailer, and whether
// aliases in a listing have the same file number as the file itself.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static void readone(int d, int size, int nullpos) {
	unsigned char buf[1024];
	memset(buf, 0, sizeof buf);
	buf[1020] = 42;
	off_t before = lseek(d, 0, SEEK_CUR), base = -1;
	int n = syscall(344, d, buf, size, nullpos ? NULL : &base);
	int err = n < 0 ? errno : 0;
	printf("%d: bytes %d errno %d base %d advanced %d trailer %d\n", size, n, err, base == before,
	       lseek(d, 0, SEEK_CUR) != before, buf[1020]);
}

static void ids(int d, ino_t ino, int call, ino_t self, ino_t parent) {
	unsigned char buf[1024];
	off_t base;
	lseek(d, 0, SEEK_SET);
	int n = syscall(call, d, buf, sizeof buf, &base);
	int same = 0, dots = 0;
	for (int i = 0; i < n;) {
		int old = call == 196;
		uint16_t len;
		uint64_t id = 0;
		memcpy(&id, buf + i, old ? 4 : 8);
		memcpy(&len, buf + i + (old ? 4 : 16), 2);
		if (!len || len > n - i) exit(1);
		if (buf[i + (old ? 6 : 20)] == DT_REG && id == (old ? (uint32_t)ino : ino)) same++;
		const char *name = (char *)buf + i + (old ? 8 : 21);
		if (!strcmp(name, ".") && id == (old ? (uint32_t)self : self)) dots++;
		if (!strcmp(name, "..") && id == (old ? (uint32_t)parent : parent)) dots++;
		i += len;
	}
	printf("%d: matching file numbers %d dots %d\n", call, same, dots);
}

static void image(void) {
	DIR *dir = opendir("/usr");
	if (!dir) exit(1);
	int fd = dirfd(dir), same = 0;
	struct stat st;
	for (struct dirent *e; (e = readdir(dir));) {
		if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..") && strcmp(e->d_name, "lib")) continue;
		if (!fstatat(fd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) && e->d_ino == st.st_ino) same++;
	}
	struct attrlist a = {.bitmapcount = 5, .dirattr = ATTR_DIR_LINKCOUNT | ATTR_DIR_ENTRYCOUNT | ATTR_DIR_DATALENGTH};
	struct __attribute__((packed)) {
		uint32_t size, links, entries;
		uint64_t length;
	} path = {0}, opened = {0};
	if (fstat(fd, &st) || getattrlist("/usr", &a, &path, sizeof path, 0) ||
	    fgetattrlist(fd, &a, &opened, sizeof opened, 0)) exit(1);
	printf("image: ids %d links %u entries %d length %d descriptor %d\n", same, path.links,
	       path.entries + 2 == st.st_nlink, path.length == st.st_size, !memcmp(&path, &opened, sizeof path));
	closedir(dir);
}

int main(void) {
	image();
	char path[1024];
	snprintf(path, sizeof path, "%s/records.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(path)) return 1;
	int d = open(path, O_RDONLY), f = openat(d, "a", O_CREAT | O_WRONLY, 0600);
	struct stat st, self, parent;
	if (d < 0 || f < 0 || fstat(f, &st) || fstat(d, &self) || fstatat(d, "..", &parent, 0) || linkat(d, "a", d, "b", 0)) return 1;
	readone(f, 1024, 0);
	int calls[] = {196, 344};
	for (int i = 0; i < 2; i++) {
		off_t base = -1;
		lseek(d, 0, SEEK_SET);
		int n = syscall(calls[i], d, NULL, 1024, &base);
		int err = n < 0 ? errno : 0;
		printf("%d: bad buffer errno %d unchanged %d\n", calls[i], err,
		       base == -1 && lseek(d, 0, SEEK_CUR) == 0);
	}
	for (int size = 24; size <= 64; size += 8) {
		lseek(d, 0, SEEK_SET);
		readone(d, size, 0);
	}
	readone(d, 1024, 0);
	readone(d, 1024, 0);
	lseek(d, 0, SEEK_SET);
	readone(d, 1024, 1);
	ids(d, st.st_ino, 344, self.st_ino, parent.st_ino);
	ids(d, st.st_ino, 196, self.st_ino, parent.st_ino);
	if (fchmod(d, 0400)) return 1;
	ids(d, st.st_ino, 344, self.st_ino, parent.st_ino);
	ids(d, st.st_ino, 196, self.st_ino, parent.st_ino);
	if (fchmod(d, 0700) || unlinkat(d, "a", 0) || unlinkat(d, "b", 0) || rmdir(path)) return 1;
	return 0;
}
