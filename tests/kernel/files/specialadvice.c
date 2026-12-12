// Descriptor type and range validation for allocation and read hints.
// The allocation request has zero length.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <unistd.h>

static int ask(int fd, int cmd, void *arg) {
	return fcntl(fd, cmd, arg) < 0 ? errno : 0;
}

static void probe(const char *label, int fd) {
	if (fd < 0) exit(2);
	fstore_t alloc = {0, F_PEOFPOSMODE, 0, 0, -7};
	int result = ask(fd, F_PREALLOCATE, &alloc);
	printf("%s allocate %d/%lld", label, result, alloc.fst_bytesalloc);
	alloc.fst_offset = 1;
	alloc.fst_bytesalloc = -7;
	result = ask(fd, F_PREALLOCATE, &alloc);
	printf(" invalid %d/%lld null %d", result, alloc.fst_bytesalloc, ask(fd, F_PREALLOCATE, NULL));
	struct radvisory hint = {0, 1}, negative = {-1, 1};
	printf(" advice %d negative %d", ask(fd, F_RDADVISE, &hint), ask(fd, F_RDADVISE, &negative));
	uint64_t read[3] = {0, 0, 1}, bad[3] = {0, UINT64_MAX, 1}, overflow[3] = {0, INT64_MAX, 1};
	printf(" speculative %d negative %d overflow %d null %d\n",
	       ask(fd, 101, read), ask(fd, 101, bad), ask(fd, 101, overflow), ask(fd, 101, NULL));
	close(fd);
}

int main(void) {
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/specialadvice.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir) || chdir(dir) || mkfifo("fifo", 0600) || symlink("target", "link")) return 1;
	int file = open("regular", O_RDWR | O_CREAT, 0600);
	if (file < 0 || write(file, "abc", 3) != 3) return 2;
	uint64_t hit[3] = {0, 1, 2}, past[3] = {0, 99999, 3};
	printf("regular speculative %d past EOF %d", ask(file, 101, hit), ask(file, 101, past));
	printf(" position %lld\n", lseek(file, 0, SEEK_CUR));
	close(file);
	if (unlink("regular")) return 3;
	probe("fifo read", open("fifo", O_RDONLY | O_NONBLOCK));
	probe("fifo write", open("fifo", O_RDWR | O_NONBLOCK));
	probe("symlink", open("link", O_RDONLY | O_SYMLINK));
	probe("terminal", posix_openpt(O_RDWR | O_NOCTTY));
	probe("null", open("/dev/null", O_RDWR));
	probe("directory", open(".", O_RDONLY));
	probe("queue", kqueue());
	int ends[2];
	if (pipe(ends)) return 1;
	probe("pipe", ends[1]);
	close(ends[0]);
	return unlink("link") || unlink("fifo") || chdir("/") || rmdir(dir);
}
