// F_PREALLOCATE reserves disk space without growing the logical file.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static volatile sig_atomic_t signals;
static void caught(int sig) { signals++; }

static void reserve(int fd, int mode, off_t start, off_t length) {
	fstore_t request = {F_ALLOCATEALL, mode, start, length, -7};
	struct stat before, after;
	if (fstat(fd, &before)) exit(1);
	int err = fcntl(fd, F_PREALLOCATE, &request) ? errno : 0;
	if (fstat(fd, &after)) exit(1);
	printf("mode %d at %lld for %lld: errno %d allocated %lld more blocks %d size %lld signals %d\n",
	       mode, start, length, err, request.fst_bytesalloc, after.st_blocks > before.st_blocks, after.st_size, signals);
}

int main(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/reserve.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	int fd = mkstemp(path);
	if (fd < 0 || unlink(path)) return 1;
	struct rlimit limit;
	if (getrlimit(RLIMIT_FSIZE, &limit)) return 1;
	rlim_t old = limit.rlim_cur;
	limit.rlim_cur = 1024;
	signal(SIGXFSZ, caught);
	if (setrlimit(RLIMIT_FSIZE, &limit)) return 1;
	reserve(fd, F_PEOFPOSMODE, 0, 65536);
	reserve(fd, F_PEOFPOSMODE, 0, 65536);
	reserve(fd, F_PEOFPOSMODE, 1, 1024);
	reserve(fd, F_PEOFPOSMODE, 0, -1);
	reserve(fd, F_VOLPOSMODE, 0, 1024);
	reserve(fd, F_VOLPOSMODE, 4096, 65536);
	limit.rlim_cur = old;
	if (setrlimit(RLIMIT_FSIZE, &limit)) return 1;
	return close(fd);
}
