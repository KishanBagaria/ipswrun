// What an open descriptor retains when its last directory entry is
// removed or replaced. Use a fresh directory and an ordinary xattr.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

static const char attr[] = "org.example.lastlink";
static void show(int fd, const char *when, ino_t original) {
	struct stat st;
	char value[16] = {0};
	if (fstat(fd, &st)) exit(2);
	ssize_t n = fgetxattr(fd, attr, value, sizeof value, 0, 0);
	int attrerr = errno;
	printf("%s: same %d links %u mode %o flags %x size %lld attr %s (%d)\n",
	       when, st.st_ino == original, st.st_nlink, st.st_mode & 07777, st.st_flags,
	       (long long)st.st_size, n < 0 ? "-" : value, n < 0 ? attrerr : 0);
}
int main(void) {
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/lastlink.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	if (!mkdtemp(dir) || chdir(dir)) return 3;
	for (int replace = 0; replace < 2; ++replace) {
		int fd = open("file", O_WRONLY | O_CREAT | O_EXCL, 0600);
		struct stat st;
		if (fd < 0 || fstat(fd, &st) || fsetxattr(fd, attr, "yes", 3, 0, 0) ||
		    fchflags(fd, UF_NODUMP) || write(fd, "abc", 3) != 3) return 4;
		int r = open("file", O_RDONLY);
		if (r < 0) return 5;
		show(fd, "before", st.st_ino);
		if (link("file", "other") || unlink("file")) return 6;
		show(r, "alias", st.st_ino);
		int alt = open("file", O_WRONLY | O_CREAT | O_EXCL, 0600);
		if (alt < 0 || write(alt, "new", 3) != 3) return 7;
		show(r, "reused", st.st_ino);
		if (replace ? rename("file", "other") : unlink("other")) return 8;
		show(fd, replace ? "over" : "gone", st.st_ino);
		show(alt, "replacement", st.st_ino);
		if (write(fd, "d", 1) != 1 || fsetxattr(fd, attr, "two", 3, 0, 0)) return 9;
		show(r, "changed", st.st_ino);
		close(r);
		show(fd, "writer", st.st_ino);
		close(fd);
		close(alt);
		if (unlink(replace ? "other" : "file")) return 10;
	}
	return chdir("/") || rmdir(dir);
}
