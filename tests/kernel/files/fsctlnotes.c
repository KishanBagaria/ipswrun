// What a kqueue watching a file or a directory for its changes (EVFILT_VNODE) is told of
// fsctl requests that Spotlight makes of what it watches: APFS's bulk access check ('J' 13) of a
// directory and of a file, and the hot file state (HFSIOC_SET_HOTFILE_STATE) Foundation sets of
// a directory it makes. fchmod is the control, which tells NOTE_ATTRIB. It prints the same on a
// Mac as under ipswrun.
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <unistd.h>

int fsctl(const char *, unsigned long, void *, unsigned int);

#define ALL (NOTE_DELETE | NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_LINK | NOTE_RENAME | NOTE_REVOKE | NOTE_FUNLOCK)

static int watch(const char *path, int *fd) {
	int kq = kqueue();
	*fd = open(path, O_EVTONLY);
	struct kevent ev;
	EV_SET(&ev, *fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, ALL, 0, 0);
	kevent(kq, &ev, 1, NULL, 0, NULL);
	return kq;
}

static void told(const char *what, int kq, int r) {
	struct kevent ev;
	struct timespec none = {0, 0};
	int n = kevent(kq, NULL, 0, &ev, 1, &none);
	printf("%s: %s; told %#x\n", what, r ? "failed" : "done", n > 0 ? (unsigned)ev.fflags : 0);
}

static int bulk(const char *path, uint64_t id) {
	unsigned char out = 0xee, req[40] = {0};
	uint32_t count = 1;
	uint64_t pi = (uintptr_t)&id, po = (uintptr_t)&out, mode = 4; // to read
	memcpy(req, &count, 4);
	memcpy(req + 8, &pi, 8);
	memcpy(req + 16, &po, 8);
	memcpy(req + 32, &mode, 8);
	return fsctl(path, 0x80284a0d, req, 0);
}

int main(void) {
	char dir[1024], file[1024];
	snprintf(dir, sizeof dir, "%s/fsctlnotes.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir))
		return 1;
	snprintf(file, sizeof file, "%s/file", dir);
	close(open(file, O_CREAT | O_WRONLY, 0644));
	struct stat st;
	stat(file, &st);
	const char *names[] = {"directory", "file"};
	const char *paths[] = {dir, file};
	for (int i = 0; i < 2; i++) {
		int fd, kq = watch(paths[i], &fd);
		char what[128];
		snprintf(what, sizeof what, "%s, bulk access of the file", names[i]);
		told(what, kq, bulk(paths[i], st.st_ino));
		uint32_t state = 4; // never
		snprintf(what, sizeof what, "%s, hot file state never", names[i]);
		told(what, kq, fsctl(paths[i], 0xc004682f, &state, 0));
		snprintf(what, sizeof what, "%s, fchmod", names[i]);
		int target = open(paths[i], O_RDONLY);
		told(what, kq, fchmod(target, i ? 0600 : 0700));
		close(target);
		close(fd);
		close(kq);
	}
	unlink(file);
	rmdir(dir);
	return 0;
}
