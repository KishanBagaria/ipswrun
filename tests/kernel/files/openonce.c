// Whether a file is open only once (fsctl FSIOC_FD_ONLY_OPEN_ONCE), as installd's helper asks of
// what it stages: of a file opened once; opened again, and that closed; through a duplicate; held
// by a child too; opened by another process of its own; mapped shared with its descriptor closed,
// and privately, and unmapped; opened again only to be told of events; with an argument that is
// not zero, with options, with no argument; of a device; and by its path, and by the path of
// nothing. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioccom.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

// From xnu's bsd/sys/fsctl.h, which the SDK does not have.
#define FSIOC_FD_ONLY_OPEN_ONCE _IOWR('A', 21, uint32_t)
extern int ffsctl(int, unsigned long, void *, unsigned int);
extern int fsctl(const char *, unsigned long, void *, unsigned int);

static void said(const char *what, int r) {
	printf("%s: %d%s%s\n", what, r, r ? " " : "", r ? strerror(errno) : "");
	fflush(stdout);
}

static int once(int fd) {
	uint32_t v = 0;
	errno = 0;
	return ffsctl(fd, FSIOC_FD_ONLY_OPEN_ONCE, &v, 0);
}

int main(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/openonce-file", getenv("HOME"));
	int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0644);
	write(fd, "0123456789", 10);
	said("opened once", once(fd));
	int two = open(path, O_RDONLY);
	said("opened again", once(fd));
	close(two);
	said("that closed", once(fd));
	int d = dup(fd);
	said("through a duplicate", once(d));
	close(d);

	int go[2];
	pipe(go);
	pid_t c = fork();
	if (c == 0) {
		char b;
		close(go[1]);
		read(go[0], &b, 1);
		_exit(0);
	}
	close(go[0]);
	said("held by a child too", once(fd));
	close(go[1]);
	waitpid(c, NULL, 0);

	int ready[2], done[2];
	pipe(ready);
	pipe(done);
	c = fork();
	if (c == 0) {
		close(fd);
		close(ready[0]);
		close(done[1]);
		int own = open(path, O_RDONLY);
		write(ready[1], "r", 1);
		char b;
		read(done[0], &b, 1);
		close(own);
		_exit(0);
	}
	close(ready[1]);
	close(done[0]);
	char b;
	read(ready[0], &b, 1);
	said("opened by another process", once(fd));
	close(done[1]);
	waitpid(c, NULL, 0);
	said("that process gone", once(fd));

	void *m = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
	close(fd);
	fd = open(path, O_RDONLY);
	said("mapped shared, its descriptor closed, opened again", once(fd));
	munmap(m, 4096);
	said("unmapped", once(fd));
	m = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
	said("mapped privately", once(fd));
	munmap(m, 4096);
	said("unmapped again", once(fd));

	int events = open(path, O_EVTONLY);
	said("opened again only to be told of events", once(fd));
	close(events);

	uint32_t v = 7;
	errno = 0;
	said("an argument of 7", ffsctl(fd, FSIOC_FD_ONLY_OPEN_ONCE, &v, 0));
	printf("the argument after: %u\n", v);
	v = 0;
	errno = 0;
	said("with options", ffsctl(fd, FSIOC_FD_ONLY_OPEN_ONCE, &v, 1));
	errno = 0;
	said("with no argument", ffsctl(fd, FSIOC_FD_ONLY_OPEN_ONCE, NULL, 0));
	int null = open("/dev/null", O_RDONLY);
	said("of a device", once(null));
	close(null);
	v = 0;
	errno = 0;
	said("by its path", fsctl(path, FSIOC_FD_ONLY_OPEN_ONCE, &v, 0));
	errno = 0;
	said("by the path of nothing", fsctl("/com.example.nonesuch", FSIOC_FD_ONLY_OPEN_ONCE, &v, 0));
	close(fd);
	unlink(path);
	return 0;
}
