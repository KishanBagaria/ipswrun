// Positions on a directory and on the system volume, relative to the size
// the guest sees. A failed seek leaves the old position alone.
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static void check(int fd, int whence, off_t off, off_t expect) {
	off_t at = lseek(fd, off, whence);
	if (at == -1)
		printf(" errno-%d", errno);
	else
		printf(" %s", at == expect ? "ok" : "other");
}

static void probe(const char *label, const char *path) {
	int fd = open(path, O_RDONLY);
	struct stat st;
	if (fd < 0 || fstat(fd, &st))
		exit(1);
	printf("%s:", label);
	check(fd, SEEK_SET, 5, 5);
	check(fd, SEEK_CUR, -2, 3);
	check(fd, SEEK_CUR, -4, 0);
	check(fd, SEEK_CUR, LLONG_MAX, 0);
	check(fd, SEEK_CUR, 0, 3);
	check(fd, SEEK_SET, -1, 0);
	check(fd, 99, 0, 0);
	check(fd, SEEK_END, 0, st.st_size);
	check(fd, SEEK_END, 1, st.st_size + 1);
	check(fd, SEEK_END, LLONG_MAX, 0);
	check(fd, SEEK_END, -st.st_size - 1, 0);
	check(fd, SEEK_CUR, 0, st.st_size + 1);
	check(fd, SEEK_HOLE, 0, st.st_size);
	check(fd, SEEK_DATA, 0, 0);
	check(fd, SEEK_DATA, st.st_size, 0);
	check(fd, SEEK_HOLE, st.st_size, 0);
	check(fd, SEEK_DATA, -1, 0);
	check(fd, SEEK_HOLE, -1, 0);
	puts("");
	close(fd);
}

int main(void) {
	probe("directory", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	probe("system directory", "/System/Library/CoreServices");
	probe("system file", "/System/Library/CoreServices/SystemVersion.plist");
	return 0;
}
