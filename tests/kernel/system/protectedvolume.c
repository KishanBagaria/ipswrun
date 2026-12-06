// rootless_protected_volume and rootless_protected_volume_fd: whether the volume a file is on
// is one System Integrity Protection guards, asked by a path and by a descriptor. A Mac's own
// volumes are and /dev is not, which a path through /dev/fd is whatever its descriptor is of;
// a path that names nothing fails as stat does, and a descriptor of no file is ENOTSUP. The
// two are found by name, a release that has not got them saying so. It prints the same on a
// Mac as under ipswrun.
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

static int (*by_path)(const char *);
static int (*by_fd)(int);

static void say(const char *what, int r) {
	if (r < 0)
		printf("%-34s errno %d\n", what, errno);
	else
		printf("%-34s %d\n", what, r);
}

static void path(const char *what, const char *p) {
	errno = 0;
	say(what, by_path(p));
}

static void fd(const char *what, int d) {
	errno = 0;
	say(what, by_fd(d));
}

static void both(const char *p) {
	path(p, p);
	int d = open(p, O_RDONLY);
	if (d < 0)
		return;
	fd("  by a descriptor", d);
	close(d);
}

int main(void) {
	by_path = dlsym(RTLD_DEFAULT, "rootless_protected_volume");
	by_fd = dlsym(RTLD_DEFAULT, "rootless_protected_volume_fd");
	if (!by_path || !by_fd) {
		printf("by a path: %s, by a descriptor: %s\n", by_path ? "there" : "not there", by_fd ? "there" : "not there");
		return 0;
	}
	both("/");
	both("/System");
	both("/System/Volumes/Data");
	both("/System/Volumes/Preboot");
	both("/private/tmp");
	both("/tmp");
	both("/etc/hosts");
	both(".");
	if (getenv("HOME")) {
		path("the home", getenv("HOME"));
		int d = open(getenv("HOME"), O_RDONLY);
		fd("  by a descriptor", d);
		close(d);
	}
	both("/dev");
	both("/dev/null");
	path("/dev/fd", "/dev/fd");

	char name[32];
	int file = open("/etc/hosts", O_RDONLY), p[2];
	pipe(p);
	snprintf(name, sizeof name, "/dev/fd/%d", file);
	path("/dev/fd of a file", name);
	snprintf(name, sizeof name, "/dev/fd/%d", p[0]);
	path("/dev/fd of a pipe", name);
	path("/dev/fd of no descriptor", "/dev/fd/99");

	path("a path that is not there", "/nonexistent/x");
	path("an empty path", "");
	path("no path", NULL);
	path("a file as a directory", "/etc/hosts/x");
	path("a file with a slash", "/etc/hosts/");

	fd("descriptor -1", -1);
	fd("descriptor 99", 99);
	fd("a pipe to read", p[0]);
	fd("a pipe to write", p[1]);
	fd("a socket", socket(AF_UNIX, SOCK_STREAM, 0));
	fd("a datagram socket", socket(AF_INET, SOCK_DGRAM, 0));
	fd("a kqueue", kqueue());
	shm_unlink("/ipswrun.protected");
	fd("shared memory", shm_open("/ipswrun.protected", O_RDWR | O_CREAT, 0600));
	shm_unlink("/ipswrun.protected");
	return 0;
}
