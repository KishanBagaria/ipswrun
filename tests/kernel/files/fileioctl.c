// FIOASYNC and FIONBIO set open-file status visible through dup.
// FIOCLEX sets just one descriptor. FIONREAD follows the shared offset.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

static int ask(int fd, unsigned long cmd, int *arg) {
	return ioctl(fd, cmd, arg) == -1 ? errno : 0;
}

static int flags(int fd) {
	return fcntl(fd, F_GETFL) & (O_ASYNC | O_NONBLOCK);
}

static void probe(const char *label, int fd) {
	int other = dup(fd);
	if (other < 0) exit(2);
	int on = -1, off = 0, count = -1;
	int err = ask(fd, FIOASYNC, &on);
	printf("%s async %d/%x", label, err, flags(other));
	err = ask(other, FIONBIO, &on);
	printf(" nonblock %d/%x", err, flags(fd));
	err = ask(fd, FIOASYNC, NULL);
	printf(" null %d/%x", err, flags(other));
	err = ask(other, FIOASYNC, &off);
	printf(" clear %d/%x", err, flags(fd));
	err = ask(fd, FIONBIO, &off);
	printf(" blocking %d/%x", err, flags(other));
	err = ask(fd, FIOCLEX, NULL);
	printf(" cloexec %d/%d/%d", err, fcntl(fd, F_GETFD), fcntl(other, F_GETFD));
	err = ask(fd, FIONCLEX, NULL);
	printf(" inherit %d/%d", err, fcntl(fd, F_GETFD));
	struct stat st;
	if (fstat(fd, &st)) exit(3);
	err = ask(fd, FIONREAD, &count);
	printf(" available %d/%d/%d\n", err, count == st.st_size, count == 0);
	close(other);
	close(fd);
}

static void available(int fd, int from) {
	int n = -1, other = dup(fd);
	if (other < 0 || lseek(fd, from, SEEK_SET) != from) exit(4);
	int err = ask(other, FIONREAD, &n);
	printf("offset %d error %d bytes %d position %lld\n", from, err, n, lseek(fd, 0, SEEK_CUR));
	close(other);
}

int main(void) {
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/fileioctl.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir) || chdir(dir)) return 1;
	int fd = open("file", O_CREAT | O_RDWR, 0600);
	if (fd < 0 || write(fd, "hello", 5) != 5) return 1;
	available(fd, 2);
	available(fd, 5);
	available(fd, 7);
	available(fd, 0);
	probe("file", fd);
	probe("directory", open(".", O_RDONLY));
	probe("image", open("/usr/lib/dyld", O_RDONLY));
	probe("null", open("/dev/null", O_RDONLY));
	probe("zero", open("/dev/zero", O_RDONLY));
	probe("random", open("/dev/random", O_RDONLY));
	probe("urandom", open("/dev/urandom", O_RDONLY));
	if (symlink("file", "link")) return 1;
	probe("symlink", open("link", O_RDONLY | O_SYMLINK));
	return unlink("link") || unlink("file") || chdir("/") || rmdir(dir);
}
