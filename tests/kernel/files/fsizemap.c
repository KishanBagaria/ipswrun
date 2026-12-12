// Check which operations on an existing file larger than RLIMIT_FSIZE
// raise SIGXFSZ. Report the last byte and size after each operation.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/clonefile.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static volatile sig_atomic_t signals;
static void caught(int sig) { signals++; }

enum { length = 3000 };
static void result(const char *what, int rc, const char *path) {
	int error = rc < 0 ? errno : 0;
	int fd = open(path, O_RDONLY);
	struct stat st;
	char byte;
	int ok = fd >= 0 && !fstat(fd, &st) && pread(fd, &byte, 1, length - 1) == 1;
	if (fd >= 0) close(fd);
	printf("%s error %d signals %d size %lld last %c\n", what, error, signals,
	       ok ? st.st_size : -1LL, ok ? byte : '?');
	signals = 0;
}

int main(void) {
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/fsizemap.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir) || chdir(dir) || mkdir("tree", 0700)) return 1;
	const char *path = "tree/source";
	int fd = open(path, O_CREAT | O_RDWR, 0600);
	if (fd < 0 || pwrite(fd, "a", 1, length - 1) != 1) return 1;
	int page = getpagesize();
	char *early = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (early == MAP_FAILED || signal(SIGXFSZ, caught) == SIG_ERR) return 1;
	struct rlimit original;
	if (getrlimit(RLIMIT_FSIZE, &original)) return 1;
	struct rlimit limit = original;
	limit.rlim_cur = 1000;
	if (setrlimit(RLIMIT_FSIZE, &limit)) return 1;
	result("pwrite", pwrite(fd, "b", 1, length - 1), path);
	early[length - 1] = 'c';
	early[length] = 'x'; // in the last page, outside the file
	result("mapped before limit", msync(early, page, MS_SYNC), path);
	if (munmap(early, page)) return 1;
	char *shared = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (shared == MAP_FAILED) return 1;
	shared[length - 1] = 'd';
	result("clonefile", clonefile(path, "copy", 0), "copy");
	result("mapped after limit", msync(shared, page, MS_SYNC), path);
	if (munmap(shared, page)) return 1;
	char *private = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	if (private == MAP_FAILED) return 1;
	private[length - 1] = 'e';
	result("private", msync(private, page, MS_SYNC), path);
	if (munmap(private, page)) return 1;
	limit.rlim_cur = 0;
	if (setrlimit(RLIMIT_FSIZE, &limit)) return 1;
	result("fclonefileat", fclonefileat(fd, AT_FDCWD, "byfd", 0), "byfd");
	result("directory", clonefile("tree", "nested", 0), "nested/source");
	if (setrlimit(RLIMIT_FSIZE, &original)) return 1;
	close(fd);
	unlink("copy");
	unlink("byfd");
	unlink("nested/source");
	rmdir("nested");
	return unlink(path) || rmdir("tree") || chdir("/") || rmdir(dir);
}
