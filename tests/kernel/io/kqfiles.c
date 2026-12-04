// A kqueue asked of what is not a socket: a file (how much is left to read from where it is,
// and that it can always be written), the wrong end of a pipe, another kqueue and itself, a
// directory and /dev/null, and what it says of a watch that is not there or of a descriptor
// that is closed, by kevent and by kevent64. It prints the same natively on a Mac as under
// ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <unistd.h>

static const struct timespec at_once = {0, 0};

static const char *said(int n) {
	static char text[4][48];
	static int next;
	char *t = text[next++ % 4];
	if (n < 0)
		snprintf(t, 48, "-1 (%s)", strerror(errno));
	else
		snprintf(t, 48, "%d", n);
	return t;
}

static const char *change(int kq, uintptr_t ident, int filter, int flags, unsigned fflags, long data) {
	struct kevent c;
	EV_SET(&c, ident, filter, flags, fflags, data, NULL);
	return said(kevent(kq, &c, 1, NULL, 0, NULL));
}

// receipt makes a change with room for an answer, and prints the answer.
static void receipt(const char *what, int kq, uintptr_t ident, int filter, int flags) {
	struct kevent c, e;
	memset(&e, 0, sizeof e);
	EV_SET(&c, ident, filter, flags, 0, 0, NULL);
	int n = kevent(kq, &c, 1, &e, 1, &at_once);
	printf("%s: %s", what, said(n));
	if (n > 0)
		printf("; filter %d flags %#x data %ld (%s)", e.filter, e.flags, (long)e.data, e.flags & EV_ERROR ? strerror((int)e.data) : "no error");
	printf("\n");
}

static void events(const char *what, int kq) {
	struct kevent e[4];
	memset(e, 0, sizeof e);
	int n = kevent(kq, NULL, 0, e, 4, &at_once);
	printf("%s: %s", what, said(n));
	for (int i = 0; i < n; i++)
		printf("; filter %d flags %#x fflags %#x data %ld", e[i].filter, e[i].flags, e[i].fflags, (long)e[i].data);
	printf("\n");
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	int kq = kqueue();

	// A file.
	char name[1024];
	snprintf(name, sizeof name, "%s/kqfiles.%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	int fd = open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
	if (fd < 0) {
		perror(name);
		return 1;
	}
	printf("read of an empty file: %s\n", change(kq, fd, EVFILT_READ, EV_ADD, 0, 0));
	events("empty", kq);
	write(fd, "0123456789", 10);
	events("ten written, at the end", kq);
	lseek(fd, 0, SEEK_SET);
	events("at the start", kq);
	lseek(fd, 4, SEEK_SET);
	events("at 4", kq);
	lseek(fd, 15, SEEK_SET);
	events("at 15, past the end", kq);
	lseek(fd, 0, SEEK_SET);
	printf("at least 100 asked for: %s\n", change(kq, fd, EVFILT_READ, EV_ADD, NOTE_LOWAT, 100));
	events("less than was asked for", kq);
	printf("told once until something changes: %s\n", change(kq, fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0));
	events("first", kq);
	events("again, nothing changed", kq);
	lseek(fd, 2, SEEK_SET);
	events("after a seek", kq);
	pwrite(fd, "ab", 2, 10);
	events("after a write", kq);
	printf("write of a file: %s\n", change(kq, fd, EVFILT_WRITE, EV_ADD, 0, 0));
	events("read and write", kq);
	close(fd);
	events("after it was closed", kq);
	unlink(name);

	// What cannot be watched.
	int dir = open("/", O_RDONLY), null = open("/dev/null", O_RDWR);
	printf("read of a directory: %s\n", change(kq, dir, EVFILT_READ, EV_ADD, 0, 0));
	printf("read of /dev/null: %s\n", change(kq, null, EVFILT_READ, EV_ADD, 0, 0));
	printf("write of /dev/null: %s\n", change(kq, null, EVFILT_WRITE, EV_ADD, 0, 0));
	events("of /dev/null", kq);
	close(dir);
	close(null);

	// The wrong end of a pipe.
	int p[2];
	pipe(p);
	printf("write of a pipe's reading end: %s\n", change(kq, p[0], EVFILT_WRITE, EV_ADD, 0, 0));
	printf("read of its writing end: %s\n", change(kq, p[1], EVFILT_READ, EV_ADD, 0, 0));
	events("both ends open", kq);
	write(p[1], "x", 1);
	events("a byte in it", kq);
	close(p[1]);
	events("the writing end closed", kq);
	close(p[0]);
	events("both closed", kq);

	// Another kqueue, and itself.
	int inner = kqueue();
	printf("read of another kqueue: %s\n", change(kq, inner, EVFILT_READ, EV_ADD, 0, 0));
	printf("read of itself: %s\n", change(kq, kq, EVFILT_READ, EV_ADD, 0, 0));
	events("the other has nothing", kq);
	struct pollfd pf = {inner, POLLIN | POLLOUT, 0};
	printf("poll of it: %s, revents %#x\n", said(poll(&pf, 1, 0)), pf.revents);
	printf("the other is given two events of its own: %s %s\n", change(inner, 1, EVFILT_USER, EV_ADD, NOTE_TRIGGER, 0),
		change(inner, 2, EVFILT_USER, EV_ADD, NOTE_TRIGGER, 0));
	events("the other has two", kq);
	pf.revents = 0;
	pf.events = POLLIN;
	printf("poll of it: %s, revents %#x\n", said(poll(&pf, 1, 0)), pf.revents);
	close(inner);
	events("the other closed", kq);

	// Watches that are not there, and a descriptor that is closed.
	receipt("take away a watch that is not there", kq, 0, EVFILT_READ, EV_DELETE);
	receipt("the same with a receipt asked for", kq, 0, EVFILT_READ, EV_DELETE | EV_RECEIPT);
	receipt("watch a descriptor that is closed", kq, 99, EVFILT_READ, EV_ADD);
	receipt("an event of its own with a receipt", kq, 7, EVFILT_USER, EV_ADD | EV_RECEIPT);
	receipt("a file's changes, none watched, taken away", kq, 0, EVFILT_VNODE, EV_DELETE | EV_RECEIPT);

	// kevent64, told to answer at once and to give only what went wrong.
	struct kevent64_s c64, e64;
	memset(&e64, 0, sizeof e64);
	EV_SET64(&c64, 8, EVFILT_USER, EV_ADD, NOTE_TRIGGER, 0, 0, 0, 0);
	printf("kevent64 at once: %s", said(kevent64(kq, &c64, 1, &e64, 1, KEVENT_FLAG_IMMEDIATE, NULL)));
	printf("; ident %llu filter %d\n", e64.ident, e64.filter);
	EV_SET64(&c64, 9, EVFILT_USER, EV_ADD, NOTE_TRIGGER, 0, 0, 0, 0);
	printf("kevent64, only what went wrong, of a good change: %s\n", said(kevent64(kq, &c64, 1, &e64, 1, KEVENT_FLAG_ERROR_EVENTS, NULL)));
	memset(&e64, 0, sizeof e64);
	EV_SET64(&c64, 55, EVFILT_USER, EV_DELETE, 0, 0, 0, 0, 0);
	printf("of a bad one: %s", said(kevent64(kq, &c64, 1, &e64, 1, KEVENT_FLAG_ERROR_EVENTS, NULL)));
	printf("; ident %llu flags %#x data %lld (%s)\n", e64.ident, e64.flags, e64.data, strerror((int)e64.data));
	return 0;
}
