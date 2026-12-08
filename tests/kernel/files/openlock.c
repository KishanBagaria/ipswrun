// A file opened with a lock on the whole of it (O_SHLOCK, O_EXLOCK): who else may then open it
// so or lock it, that one who waits is given it when it is let go, and that a file to be cut
// to nothing is cut only once the lock is had. It prints the same natively on a Mac as under
// ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *said(long r) {
	static char text[32][64];
	static int next;
	char *t = text[next++ % 32];
	if (r < 0)
		snprintf(t, 64, "-1 (%s)", strerror(errno));
	else
		snprintf(t, 64, "%s", r > 2 ? "opened" : "0");
	return t;
}

// shut closes what was opened, if it was, and says what the open said.
static const char *shut(int fd) {
	const char *t = said(fd);
	if (fd >= 0)
		close(fd);
	return t;
}

static long size(const char *path) {
	struct stat st;
	return stat(path, &st) ? -1 : (long)st.st_size;
}

int main(void) {
	setvbuf(stdout, 0, _IONBF, 0);
	char tmp[1024], made[1024];
	snprintf(tmp, sizeof tmp, "%s/openlock.%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	snprintf(made, sizeof made, "%s.made", tmp);
	int a = open(tmp, O_CREAT | O_RDWR | O_EXLOCK, 0644);
	write(a, "twelve bytes", 12);
	printf("opened with O_EXLOCK: %s, its flags %#x; again with O_EXLOCK, not to wait: %s; with O_SHLOCK: %s; plainly: %s; flock by another open: %s\n", said(a), fcntl(a, F_GETFL),
	       shut(open(tmp, O_RDWR | O_EXLOCK | O_NONBLOCK)), shut(open(tmp, O_RDWR | O_SHLOCK | O_NONBLOCK)), shut(open(tmp, O_RDWR)), said(flock(open(tmp, O_RDWR), LOCK_EX | LOCK_NB)));
	printf("to cut it to nothing, with O_EXLOCK and not to wait: %s, and it is %ld bytes; to make it anew: %s; another to be made, locked: %s, and one more of it: %s\n",
	       shut(open(tmp, O_RDWR | O_TRUNC | O_EXLOCK | O_NONBLOCK)), size(tmp), shut(open(tmp, O_RDWR | O_CREAT | O_EXCL | O_EXLOCK | O_NONBLOCK, 0644)),
	       said(open(made, O_RDWR | O_CREAT | O_EXCL | O_EXLOCK | O_NONBLOCK, 0644)), shut(open(made, O_RDONLY | O_SHLOCK | O_NONBLOCK)));

	// One that waits has it when it is let go, and cuts the file then.
	pid_t child = fork();
	if (!child) {
		close(a); // its own of what the lock is on, which would keep it locked
		int fd = open(tmp, O_RDWR | O_TRUNC | O_EXLOCK);
		printf("one that waits to cut it: %s, and it is %ld bytes; another may not have it meanwhile: %s\n", said(fd), size(tmp), shut(open(tmp, O_RDONLY | O_SHLOCK | O_NONBLOCK)));
		_exit(0);
	}
	usleep(200000);
	printf("while one waits it is %ld bytes\n", size(tmp));
	close(a);
	int status;
	waitpid(child, &status, 0);

	int s = open(tmp, O_RDONLY | O_SHLOCK);
	printf("opened with O_SHLOCK: %s, its flags %#x; again with O_SHLOCK: %s; with O_EXLOCK, not to wait: %s; with both: %s\n", said(s), fcntl(s, F_GETFL), shut(open(tmp, O_RDONLY | O_SHLOCK | O_NONBLOCK)),
	       shut(open(tmp, O_RDWR | O_EXLOCK | O_NONBLOCK)), shut(open(tmp, O_RDWR | O_EXLOCK | O_SHLOCK | O_NONBLOCK)));
	printf("let go by flock: %s, then with O_EXLOCK: %s; closed, then: %s\n", said(flock(s, LOCK_UN)), shut(open(tmp, O_RDWR | O_EXLOCK | O_NONBLOCK)), (close(s), shut(open(tmp, O_RDWR | O_EXLOCK | O_NONBLOCK))));
	int both = open(tmp, O_RDWR | O_EXLOCK | O_SHLOCK);
	printf("with both, of one nobody has: %s; then another with O_SHLOCK: %s\n", said(both), shut(open(tmp, O_RDONLY | O_SHLOCK | O_NONBLOCK)));
	close(both);
	// One that nobody has is cut at once; and one that waits cuts the file it opened, though its
	// name is gone by then.
	int w = open(tmp, O_WRONLY);
	write(w, "some bytes", 10);
	close(w);
	int held = open(tmp, O_RDWR | O_TRUNC | O_EXLOCK);
	printf("to cut one nobody has, with O_EXLOCK: %s, and it is %ld bytes\n", said(held), size(tmp));
	write(held, "old", 3);
	child = fork();
	if (!child) {
		close(held);
		int fd = open(tmp, O_RDWR | O_TRUNC | O_EXLOCK);
		struct stat st;
		fstat(fd, &st);
		printf("one that waits while the name is taken away: %s; what it opened is %ld bytes, and the name is %s\n", said(fd), (long)st.st_size, size(tmp) < 0 ? "gone" : "there");
		_exit(0);
	}
	usleep(200000);
	printf("its name taken away: %s\n", said(unlink(tmp)));
	close(held);
	waitpid(child, &status, 0);
	int dir = open(getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", O_RDONLY | O_SHLOCK);
	printf("a directory with O_SHLOCK: %s; a file that is not there, with O_EXLOCK: %s\n", shut(dir), shut(open("/nowhere/at/all", O_RDONLY | O_EXLOCK)));
	unlink(tmp), unlink(made);
	return 0;
}
