// Register after replacing the name. The descriptor still identifies the original link.
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <unistd.h>

static void report(int kq, const char *what) {
	struct kevent ev;
	struct timespec now = {0};
	int n = kevent(kq, NULL, 0, &ev, 1, &now);
	if (n < 0) err(1, "kevent");
	printf("%s: %d flags %#x\n", what, n, n ? ev.fflags : 0);
}

int main(void) {
	char dir[1024];
	snprintf(dir, sizeof(dir), "%s/linkwatch.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	if (!mkdtemp(dir) || chdir(dir) || symlink("target", "link")) err(1, "setup");
	int fd = open("link", O_RDONLY | O_SYMLINK);
	if (fd < 0 || rename("link", "moved") || symlink("other", "link")) err(1, "replace");
	int kq = kqueue();
	struct kevent ev;
	EV_SET(&ev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_DELETE | NOTE_RENAME, 0, 0);
	if (kevent(kq, &ev, 1, NULL, 0, NULL)) err(1, "watch");
	if (unlink("link")) err(1, "unlink replacement");
	report(kq, "replacement removed");
	if (rename("moved", "final")) err(1, "rename");
	report(kq, "original renamed");
	if (unlink("final")) err(1, "unlink");
	report(kq, "original removed");
	close(kq);
	close(fd);
	if (chdir("/") || rmdir(dir)) err(1, "cleanup");
	return 0;
}
