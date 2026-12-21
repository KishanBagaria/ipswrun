// openevt: fcntl F_CHECK_OPENEVT (58), which says whether a file is marked to be opened for
// events only by a process that asks for that, and marks it or not: of a file, through each of
// its descriptors, while one of them is open, a copy's among them, and after the last is closed;
// of a directory, a file of the system and a device; of a named pipe, through either end, while
// either is open; and of a pipe and a socket, which are none.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define F_CHECK_OPENEVT 58

static void ask(const char *what, int fd, long arg) {
	errno = 0;
	int r = fcntl(fd, F_CHECK_OPENEVT, arg);
	printf("%s: %d (errno %d)\n", what, r, r < 0 ? errno : 0);
}

int main(void) {
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/openevt.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir) || chdir(dir)) return 1;
	int fd = open("f.txt", O_RDWR | O_CREAT, 0644);
	ask("a file, asked", fd, 0);
	ask("marked", fd, 1);
	ask("marked again", fd, 1);
	ask("marked with 2", fd, 2);
	int other = open("f.txt", O_RDONLY);
	ask("another descriptor of it, marked", other, 1);
	ask("not marked", fd, 0);
	ask("the other, not marked", other, 0);
	ask("marked with -1", fd, -1);
	close(fd);
	ask("the first closed, the other asked", other, 0);
	ask("marked through the other", other, 1);
	close(other);
	fd = open("f.txt", O_RDONLY);
	ask("every descriptor closed, opened again", fd, 1);
	int later = open("f.txt", O_RDONLY);
	close(fd);
	ask("one opened after it was marked, the first closed", later, 1);
	int copy = dup(later);
	close(later);
	ask("a copy left open", copy, 1);
	pid_t child = fork();
	if (child == 0) {
		sleep(1);
		_exit(0);
	}
	close(copy);
	fd = open("f.txt", O_RDONLY);
	ask("a copied process holds it", fd, 0);
	ask("marked", fd, 1);
	close(fd);
	waitpid(child, NULL, 0);
	fd = open("f.txt", O_RDONLY);
	ask("the copied process gone", fd, 0);
	close(fd);
	fd = open("f.txt", O_RDONLY | O_EVTONLY);
	ask("for events only", fd, 1);
	ask("for events only, again", fd, 0);
	close(fd);
	mkdir("d", 0755);
	fd = open("d", O_RDONLY);
	ask("a directory", fd, 1);
	ask("a directory, again", fd, 0);
	close(fd);
	fd = open("/System/Library/CoreServices/SystemVersion.plist", O_RDONLY);
	ask("a file of the system", fd, 1);
	ask("a file of the system, again", fd, 0);
	close(fd);
	fd = open("/dev/null", O_RDWR);
	ask("/dev/null", fd, 1);
	ask("/dev/null, again", fd, 0);
	close(fd);
	mkfifo("p", 0644);
	mkfifo("q", 0644);
	int r = open("p", O_RDONLY | O_NONBLOCK), w = open("p", O_WRONLY | O_NONBLOCK);
	int q = open("q", O_RDONLY | O_NONBLOCK);
	ask("a named pipe", r, 1);
	ask("its other end", w, 1);
	ask("another named pipe", q, 0);
	close(r);
	ask("one end closed, the other asked", w, 1);
	close(w);
	r = open("p", O_RDONLY | O_NONBLOCK);
	ask("a named pipe nobody had open, opened again", r, 0);
	close(r);
	close(q);
	int p[2];
	pipe(p);
	ask("a pipe", p[0], 1);
	ask("a socket", socket(AF_UNIX, SOCK_STREAM, 0), 1);
	ask("no descriptor", 99, 1);
	return unlink("f.txt") || unlink("p") || unlink("q") || rmdir("d") || chdir("/") || rmdir(dir);
}
