// fcntl's F_GETPATH_NOFIRMLINK: an open file's path with no firmlink in it, which on a Mac is the
// data volume's own for what is there, however it was opened, and is F_GETPATH's of anything
// else. What is no file at all has none (EBADF), and a path that has no room in MAXPATHLEN bytes
// with its end is refused (ENOSPC), with nothing written.
#include <errno.h>
#include <fcntl.h>
#include <semaphore.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#ifndef F_GETPATH_NOFIRMLINK
#define F_GETPATH_NOFIRMLINK 102
#endif

static void show(const char *what, int fd) {
	char path[MAXPATHLEN], plain[MAXPATHLEN];
	memset(path, 'x', sizeof path), memset(plain, 'x', sizeof plain);
	int r = fcntl(fd, F_GETPATH, path), e = errno;
	int s = fcntl(fd, F_GETPATH_NOFIRMLINK, plain), f = errno;
	printf("%s: ", what);
	r ? printf("errno %d, ", e) : printf("%d %s, ", r, path);
	s ? printf("errno %d%s\n", f, plain[0] == 'x' ? "" : " and written") : printf("%d %s%s\n", s, plain, plain[strlen(plain) + 1] == 'x' ? "" : ", more written");
}

static void one(const char *path, int flags) {
	int fd = open(path, flags);
	if (fd < 0) {
		printf("%s: open errno %d\n", path, errno);
		return;
	}
	show(path, fd);
	close(fd);
}

#define DIR "/private/var/tmp/"
int necp_open(int flags);

// A file whose path is of a length, in folders that are gone into one at a time.
static void deep(int length) {
	char name[256];
	int at[8], n = 0, left = length - (int)strlen(DIR "nofirmlink.deep");
	memset(name, 'd', sizeof name);
	unlink(DIR "nofirmlink.deep");
	if (mkdir(DIR "nofirmlink.deep", 0700) || (at[0] = open(DIR "nofirmlink.deep", O_RDONLY)) < 0) {
		printf("deep: errno %d\n", errno);
		return;
	}
	name[200] = 0;
	for (; left > 220; left -= 201, n++)
		if (mkdirat(at[n], name, 0700) || (at[n + 1] = openat(at[n], name, O_RDONLY)) < 0) printf("deep folder: errno %d\n", errno);
	name[200] = 'd', name[left - 1] = 0;
	int fd = openat(at[n], name, O_CREAT | O_RDWR, 0600);
	printf("a path of %d:", length);
	int cmds[] = {F_GETPATH, F_GETPATH_NOFIRMLINK};
	for (int i = 0; i < 2; i++) {
		char path[2 * MAXPATHLEN];
		memset(path, 'x', sizeof path);
		int r = fcntl(fd, cmds[i], path), e = errno, past = 0;
		for (int j = MAXPATHLEN; j < (int)sizeof path; j++) past |= path[j] != 'x';
		r ? printf(" errno %d%s", e, path[0] == 'x' ? "" : " and written") : printf(" %d of %zu", r, strlen(path));
		printf("%s%s", past ? " past the end" : "", i ? "\n" : ",");
	}
	close(fd);
	unlinkat(at[n], name, 0);
	for (name[left - 1] = 'd', name[200] = 0; n >= 0; n--) {
		close(at[n]);
		if (n) unlinkat(at[n - 1], name, AT_REMOVEDIR);
	}
	if (rmdir(DIR "nofirmlink.deep")) printf("deep left: errno %d\n", errno);
}

int main(void) {
	const char *paths[] = {"/", "/usr", "/usr/lib/dyld", "/dev", "/dev/null", "/tmp", "/private/tmp", "/private/var", "/var/db"};
	const char *macs[] = {
	    "/Users", "/Users/Shared", "/Library", "/Applications", "/usr/local", "/System/Volumes", "/System/Volumes/Data", "/System/Volumes/Data/Users", "/System/Volumes/Data/private/tmp",
	    "/System/Volumes/Preboot", "/System/Library/CoreServices", "/System/Library/Caches",
	};
	for (unsigned i = 0; i < sizeof paths / sizeof *paths; i++) one(paths[i], O_RDONLY);
	struct stat st;
	if (!stat("/System/Volumes/Data", &st))
		for (unsigned i = 0; i < sizeof macs / sizeof *macs; i++) one(macs[i], O_RDONLY);
	one("/private/var", O_RDONLY | O_EVTONLY);
	const char *file = DIR "nofirmlink.file", *moved = DIR "nofirmlink.moved";
	int fd = open(file, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0) printf("not made: errno %d\n", errno);
	show("made", fd);
	rename(file, moved);
	show("renamed", fd);
	int again = dup(fd);
	show("dup", again);
	close(again), close(fd);
	unlink(moved);
	for (int length = 1002; length < 1005; length++) deep(length);
	for (int length = 1022; length < 1026; length++) deep(length);
	if (mkfifo(file, 0600) || (fd = open(file, O_RDWR | O_NONBLOCK)) < 0) printf("no named pipe: errno %d\n", errno);
	show("named pipe", fd);
	rename(file, moved);
	show("named pipe renamed", fd);
	close(fd);
	unlink(moved);
	int first = posix_openpt(O_RDWR | O_NOCTTY);
	if (first < 0 || grantpt(first) || unlockpt(first)) printf("no terminal: errno %d\n", errno);
	show("terminal's first end", first);
	const char *second = ptsname(first);
	fd = open(second, O_RDWR | O_NOCTTY);
	char path[MAXPATHLEN], plain[MAXPATHLEN];
	int r = fcntl(fd, F_GETPATH, path), q = fcntl(fd, F_GETPATH_NOFIRMLINK, plain);
	printf("terminal's second end: %d %s, %d %s\n", r, r || strcmp(path, second) ? "another" : "its name", q, q || strcmp(plain, second) ? "another" : "its name");
	close(fd), close(first);
	int p[2];
	pipe(p);
	show("pipe", p[0]);
	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	show("socket", s);
	show("kqueue", kqueue());
	char name[32];
	snprintf(name, sizeof name, "/nofirm.%d", getpid());
	fd = shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
	printf("%s", fd < 0 ? "not made, " : "");
	show("shared memory", fd);
	shm_unlink(name);
	sem_t *sem = sem_open(name, O_CREAT | O_EXCL, 0600, 1);
	printf("%s", sem == SEM_FAILED ? "not made, " : "");
	show("semaphore", sem == SEM_FAILED ? -1 : (int)(intptr_t)sem);
	sem_unlink(name);
	fd = necp_open(0);
	printf("%s", fd < 0 ? "not made, " : "");
	show("network policy client", fd);
	show("closed", 200);
	fd = open("/usr", O_RDONLY);
	r = fcntl(fd, F_GETPATH_NOFIRMLINK, (char *)8);
	printf("nowhere to write: %d errno %d\n", r, errno);
	return 0;
}
