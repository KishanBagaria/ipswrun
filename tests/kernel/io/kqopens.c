// What a kqueue that watches a directory and a file in it (EVFILT_VNODE) is told when the file
// is made, opened and cut short by each way of opening one: open, and the three that also give a
// class of protection (open_dprotected_np, openat_dprotected_np, guarded_open_dprotected_np).
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <unistd.h>

int open_dprotected_np(const char *path, int flags, int class, int dpflags, ...);
int openat_dprotected_np(int fd, const char *path, int flags, int class, int dpflags, ...) __attribute__((weak_import)); // not in the older releases' library
typedef uint64_t guardid_t;
int guarded_open_dprotected_np(const char *path, const guardid_t *guard, unsigned guardflags, int flags, int dpclass, int dpflags, ...);
int guarded_close_np(int fd, const guardid_t *guard);

static const guardid_t guard = 0x1234;

static int by(int way, const char *dir, const char *path, int flags) {
	switch (way) {
	case 0:
		return open(path, flags, 0644);
	case 1:
		return open_dprotected_np(path, flags, 3, 0, 0644);
	case 2: {
		int d = open(dir, O_RDONLY);
		int fd = openat_dprotected_np(d, "file", flags, 3, 0, 0644);
		close(d);
		return fd;
	}
	default:
		return guarded_open_dprotected_np(path, &guard, 3, flags | O_CLOEXEC, 3, 0, 0644); // GUARD_CLOSE and GUARD_DUP, which it wants
	}
}

static void shut(int way, int fd) {
	if (fd < 0) {
		printf("    not opened: errno %d\n", errno);
	} else if (way == 3) {
		guarded_close_np(fd, &guard);
	} else {
		close(fd);
	}
}

static void watch(int kq, int fd, uintptr_t which) {
	struct kevent ev;
	EV_SET(&ev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, 0x7f, 0, (void *)which);
	if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0) {
		printf("    no watch: errno %d\n", errno);
	}
}

static void told(int kq, const char *after) {
	struct kevent got[4];
	struct timespec none = {0, 0};
	int n = kevent(kq, NULL, 0, got, 4, &none);
	unsigned dir = 0, file = 0;
	for (int i = 0; i < n; i++) {
		if (got[i].udata == (void *)1) dir |= got[i].fflags; else file |= got[i].fflags;
	}
	printf("  %s: the directory %#x, the file %#x\n", after, dir, file);
}

int main(void) {
	const char *names[] = {"open", "open_dprotected_np", "openat_dprotected_np", "guarded_open_dprotected_np"};
	const char *tmp = getenv("TMPDIR");
	char top[1024], dir[1100], path[1200];
	snprintf(top, sizeof top, "%s/kqopens.XXXXXX", tmp ? tmp : "/tmp");
	if (!mkdtemp(top)) {
		printf("no directory: errno %d\n", errno);
		return 1;
	}
	for (int way = 0; way < 4; way++) {
		snprintf(dir, sizeof dir, "%s/%d", top, way);
		snprintf(path, sizeof path, "%s/file", dir);
		mkdir(dir, 0755);
		printf("%s\n", names[way]);
		if (way == 2 && openat_dprotected_np == NULL) {
			printf("  not in this library\n");
			rmdir(dir);
			continue;
		}
		int kq = kqueue(), d = open(dir, O_RDONLY);
		watch(kq, d, 1);
		shut(way, by(way, dir, path, O_WRONLY | O_CREAT));
		told(kq, "made");
		int f = open(path, O_RDWR);
		write(f, "written", 7);
		watch(kq, f, 2);
		told(kq, "watched");
		shut(way, by(way, dir, path, O_WRONLY | O_CREAT));
		told(kq, "opened again to write, to be made if not there");
		shut(way, by(way, dir, path, O_RDONLY));
		told(kq, "opened to read");
		shut(way, by(way, dir, path, O_WRONLY | O_TRUNC));
		told(kq, "cut short");
		shut(way, by(way, dir, path, O_WRONLY | O_TRUNC));
		told(kq, "cut short when empty");
		shut(way, by(way, dir, path, O_WRONLY | O_CREAT | O_EXCL));
		told(kq, "made when there");
		close(f);
		close(d);
		close(kq);
		unlink(path);
		rmdir(dir);
	}
	rmdir(top);
	return 0;
}
