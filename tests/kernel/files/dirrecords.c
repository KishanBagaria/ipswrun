// Check the directory position before each read, its trailer, and whether
// aliases in a listing have the same file number as the file itself.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

static void ids(int d, ino_t ino, int call) {
	unsigned char buf[1024];
	off_t base;
	lseek(d, 0, SEEK_SET);
	int n = syscall(call, d, buf, sizeof buf, &base);
	int same = 0;
	for (int i = 0; i < n;) {
		int old = call == 196;
		uint16_t len;
		uint64_t id = 0;
		memcpy(&id, buf + i, old ? 4 : 8);
		memcpy(&len, buf + i + (old ? 4 : 16), 2);
		if (!len || len > n - i) exit(1);
		if (buf[i + (old ? 6 : 20)] == DT_REG && id == (old ? (uint32_t)ino : ino)) same++;
		i += len;
	}
	printf("%d: matching file numbers %d\n", call, same);
}

int main(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/records.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(path)) return 1;
	int d = open(path, O_RDONLY), f = openat(d, "a", O_CREAT | O_WRONLY, 0600);
	struct stat st;
	if (d < 0 || f < 0 || fstat(f, &st) || linkat(d, "a", d, "b", 0)) return 1;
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
	ids(d, st.st_ino, 344);
	ids(d, st.st_ino, 196);
	if (fchmod(d, 0400)) return 1;
	ids(d, st.st_ino, 344);
	ids(d, st.st_ino, 196);
	if (fchmod(d, 0700) || unlinkat(d, "a", 0) || unlinkat(d, "b", 0) || rmdir(path)) return 1;
	return 0;
}
