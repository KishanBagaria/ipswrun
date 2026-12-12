// Darwin pathconf names 1 through 27, with invalid selectors on either
// side. Compare path lookup with descriptors, including non-vnodes.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static long query(const char *path, int fd, int name) {
	errno = 0;
	long value = path ? pathconf(path, name) : fpathconf(fd, name);
	return value == -1 ? -errno : value;
}

static void report(const char *label, const char *path, int fd) {
	printf("%s", label);
	for (int i = 0; i <= 28; i++) {
		long v = query(path, fd, i);
		if (path && fd >= 0 && query(NULL, fd, i) != v)
			printf(" %d=%ld/%ld", i, v, query(NULL, fd, i));
		else if (v != -EINVAL)
			printf(" %d=%ld", i, v);
	}
	puts("");
}

int main(void) {
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/pathlimits.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir) || chdir(dir) || mkfifo("fifo", 0600) || symlink("/dev/null", "sym")) return 1;
	int stream[2], sock[2], q = kqueue();
	if (q < 0 || pipe(stream) || socketpair(AF_UNIX, SOCK_STREAM, 0, sock)) return 1;
	report("pipe", NULL, stream[0]);
	report("socket", NULL, sock[0]);
	report("queue", NULL, q);
	int fifo = open("fifo", O_RDONLY | O_NONBLOCK);
	int file = open("file", O_CREAT | O_RDWR, 0600);
	int dev = open("/dev", O_RDONLY);
	int null = open("/dev/null", O_RDONLY);
	if (fifo < 0 || file < 0 || dev < 0 || null < 0) return 2;
	report("file", "file", file);
	report("dir", ".", -1);
	report("root", "/", -1);
	report("fifo", "fifo", fifo);
	report("dev", "/dev", dev);
	report("null", "/dev/null", null);
	report("symlink", "sym", -1);
	report("fd path", "/dev/fd/0", -1);
	printf("lookup failures %ld %ld %ld %ld %ld\n", query(NULL, -1, 4), query(NULL, -1, 99),
	       query("none", -1, 4), query("none", -1, 99), query("file/", -1, 4));
	close(fifo);
	close(file);
	return unlink("sym") || unlink("fifo") || unlink("file") || chdir("/") || rmdir(dir);
}
