// O_TRUNC with a lock on open: check size on a competing open and
// verify which operations the descriptor returned by open permits.
#include <TargetConditionals.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#if !TARGET_OS_IPHONE
#include <sys/wait.h>
#endif

static int result(int r) { return r < 0 ? -errno : r; }
static long size(int fd) {
	struct stat st;
	if (fstat(fd, &st)) exit(1);
	return st.st_size;
}

static void attempt(const char *label, const char *name, int flags) {
	int fd = open(name, O_NONBLOCK | O_TRUNC | O_SHLOCK | flags, 0600);
	printf("%s %x result %d\n", label, flags, fd < 0 ? -errno : 0);
	if (fd >= 0) close(fd);
}

int main(void) {
	char tmp[1024];
	snprintf(tmp, sizeof tmp, "%s/lockcut.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	if (!mkdtemp(tmp) || chdir(tmp)) return 2;
	int held = open("file", O_CREAT | O_RDWR | O_EXLOCK, 0600);
	if (held < 0 || write(held, "sample", 6) != 6 || symlink("file", "link") || mkfifo("pipe", 0600)) return 3;
	attempt("held", "file", O_RDONLY);
	printf("held size %ld\n", size(held));
	if (chmod("file", 0400)) return 4;
	attempt("denied held", "file", O_RDONLY);
	if (flock(held, LOCK_UN)) return 5;
	attempt("denied", "file", O_RDONLY);
	printf("denied size %ld\n", size(held));
	if (chmod("file", 0600)) return 6;
	int locks[] = {O_SHLOCK, O_EXLOCK, O_SHLOCK | O_EXLOCK};
	for (int i = 0; i < 3; i++) {
		if (pwrite(held, "sample", 6, 0) != 6) return 7;
		int fd = open("file", O_RDONLY | O_TRUNC | locks[i] | O_NONBLOCK);
		if (fd < 0) { printf("lock %x error %d\n", locks[i], errno); continue; }
		printf("lock %x size %ld mode %d write %d truncate %d competing %d\n", locks[i], size(fd), fcntl(fd, F_GETFL) & O_ACCMODE,
		       result(write(fd, "x", 1)), result(ftruncate(fd, 0)), result(flock(held, LOCK_EX | LOCK_NB)));
		close(fd);
	}
	attempt("new", "new", O_RDONLY | O_CREAT);
	attempt("directory", ".", O_RDONLY);
	attempt("directory", ".", O_WRONLY);
	attempt("directory", ".", O_DIRECTORY);
	attempt("link", "link", O_NOFOLLOW);
	if (pwrite(held, "sample", 6, 0) != 6) return 8;
	int linkfd = open("link", O_SYMLINK | O_NONBLOCK | O_SHLOCK | O_TRUNC);
	char buf[80];
	printf("link itself result %d length %ld target size %ld\n", linkfd < 0 ? -errno : 0, readlink("link", buf, sizeof buf), size(held));
	attempt("link conflict", "link", O_SYMLINK | O_EXLOCK);
	close(linkfd);
	attempt("link again", "link", O_SYMLINK | O_EXLOCK);
	attempt("fifo", "pipe", O_RDONLY);
	attempt("fifo", "pipe", O_RDWR);
	attempt("null", "/dev/null", O_RDONLY);
	attempt("null", "/dev/null", O_WRONLY);
	attempt("zero", "/dev/zero", O_RDWR);
#if !TARGET_OS_IPHONE
	if (flock(held, LOCK_EX)) return 9;
	fflush(stdout);
	pid_t child = fork();
	if (child < 0) return 10;
	if (!child) {
		struct stat opened, original;
		if (fstat(held, &original)) _exit(2);
		close(held);
		int fd = open("file", O_RDONLY | O_TRUNC | O_EXLOCK);
		_exit(fd < 0 || fstat(fd, &opened) ||
		      opened.st_ino != original.st_ino || opened.st_nlink || opened.st_size ||
		      result(write(fd, "x", 1)) != -EBADF);
	}
	usleep(200000);
	printf("waiting size %ld\n", size(held));
	if (unlink("file")) return 11;
	int replacement = open("file", O_CREAT | O_EXCL | O_WRONLY, 0600);
	if (replacement < 0 || write(replacement, "new", 3) != 3) return 12;
	close(held);
	int status;
	if (waitpid(child, &status, 0) < 0) return 13;
	printf("unlinked status %d replacement size %ld\n", status, size(replacement));
	close(replacement);
#else
	close(held);
#endif
	unlink("new"); unlink("link"); unlink("file"); unlink("pipe");
	return chdir("/") || rmdir(tmp);
}
