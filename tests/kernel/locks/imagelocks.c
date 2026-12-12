// A system-volume file can have both process and open-file range locks.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/file.h>
#include <unistd.h>

static int change(int fd, int cmd, short type, short whence, off_t start) {
	struct flock l = {.l_start = start, .l_len = 1, .l_type = type, .l_whence = whence};
	return fcntl(fd, cmd, &l) < 0 ? errno : 0;
}

static void query(int fd, const char *what, off_t end) {
	struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
	if (fcntl(fd, F_OFD_GETLK, &l))
		printf("%s: errno %d\n", what, errno);
	else if (l.l_type == F_UNLCK)
		printf("%s: clear\n", what);
	else
		printf("%s: type %d start %lld length %lld owner %s\n", what, l.l_type, l.l_start - end, l.l_len,
		       l.l_pid == -1 ? "open file" : l.l_pid == getpid() ? "self" : "other");
}

static int probe(const char *path) {
	puts(path);
	int a = open(path, O_RDONLY), b = open(path, O_RDONLY);
	if (a < 0 || b < 0)
		return 1;
	off_t end = lseek(a, 0, SEEK_END);
	lseek(a, 5, SEEK_SET);
	printf("write lock: %d\n", change(a, F_SETLK, F_WRLCK, SEEK_SET, 0));
	printf("process: %d\n", change(a, F_SETLK, F_RDLCK, SEEK_CUR, 2));
	query(b, "from current", 0);
	int d = dup(b);
	close(d);
	query(b, "after unrelated close", 0);
	printf("open file: %d\n", change(a, F_OFD_SETLK, F_RDLCK, SEEK_END, -2));
	query(b, "from end", end);
	d = dup(a);
	close(a);
	query(b, "duplicate remains", end);
	close(d);
	query(b, "last close", 0);
	printf("whole file: %d\n", flock(b, LOCK_SH | LOCK_NB) == 0 ? 0 : errno);
	a = open(path, O_RDONLY);
	query(a, "whole file conflict", 0);
	close(a);
	close(b);
	return 0;
}

int main(void) {
	return probe("/System/Library/CoreServices/SystemVersion.plist") ||
	       probe("/System/Library/CoreServices");
}
