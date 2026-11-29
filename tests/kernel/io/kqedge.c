// A kqueue watching an end of a pipe, or a socket of a pair, for what is new only (EV_CLEAR):
// it is told what is ready when the watch is made, or made again, and after that only when
// something happens that could make the end ready: what, differs between a pipe and a socket.
// It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <unistd.h>

static int kq, watched, other; // the end that is watched, and the other end
static char buf[1 << 16];

// told prints what the kqueue has now.
static void told(const char *what) {
	struct kevent e[4];
	struct timespec at_once = {0, 0};
	int n = kevent(kq, NULL, 0, e, 4, &at_once);
	printf("; %s: %d", what, n);
	for (int i = 0; i < n; i++)
		printf(" (to %s, %ld%s)", e[i].filter == EVFILT_READ ? "read" : "write", (long)e[i].data, e[i].flags & EV_EOF ? " and the end" : "");
}

static int watch(int filter, int flags) {
	struct kevent c;
	EV_SET(&c, watched, filter, flags, 0, 0, NULL);
	return kevent(kq, &c, 1, NULL, 0, NULL);
}

// ends makes the two ends: of a pair of sockets, or of a pipe of which the reading end (0) or
// the writing end (1) is the one watched.
static void ends(int pipe_end) {
	int v[2];
	if (pipe_end < 0) {
		socketpair(AF_UNIX, SOCK_STREAM, 0, v);
		watched = v[0], other = v[1];
	} else {
		pipe(v);
		watched = v[pipe_end], other = v[!pipe_end];
	}
	kq = kqueue();
}

static void done(void) {
	printf("\n");
	close(watched), close(kq);
}

static void reading(const char *of, int socket) {
	ends(socket ? -1 : 0);
	printf("%s watched to read, for what is new: %d", of, watch(EVFILT_READ, EV_ADD | EV_CLEAR));
	told("at first");
	write(other, "abc", 3);
	told("3 written to it");
	told("again");
	read(watched, buf, 1);
	told("1 of them read");
	if (socket) {
		write(watched, "x", 1);
		told("1 written by it");
		read(other, buf, sizeof buf);
		told("which the other reads");
	}
	write(other, "d", 1);
	told("1 more written to it");
	read(watched, buf, sizeof buf);
	told("all read");
	close(other);
	told("the other closed");
	told("again");
	done();

	ends(socket ? -1 : 0);
	write(other, "abcd", 4);
	watch(EVFILT_READ, EV_ADD | EV_CLEAR);
	printf("%s watched with 4 to read", of);
	told("at first");
	told("again");
	watch(EVFILT_READ, EV_ADD | EV_CLEAR);
	told("watched again");
	watch(EVFILT_READ, EV_ADD);
	told("and again, for more than what is new");
	told("again");
	close(other);
	done();
}

static void writing(const char *of, int socket) {
	ends(socket ? -1 : 1);
	printf("%s watched to write, for what is new: %d", of, watch(EVFILT_WRITE, EV_ADD | EV_CLEAR));
	told("at first");
	told("again");
	if (socket) {
		write(other, "abc", 3);
		told("3 written to it");
		read(watched, buf, sizeof buf);
		told("which it reads");
	}
	write(watched, "x", 1);
	told("1 written by it");
	read(other, buf, sizeof buf);
	told("which the other reads");
	fcntl(watched, F_SETFL, O_NONBLOCK);
	long sent = 0, n;
	while ((n = write(watched, buf, sizeof buf)) > 0)
		sent += n;
	told("written until no more goes in");
	read(other, buf, 1);
	told("1 of it read");
	fcntl(other, F_SETFL, O_NONBLOCK);
	long got = 1;
	while ((n = read(other, buf, sizeof buf)) > 0)
		got += n;
	printf("; all of it read: %d", got == sent);
	told("then");
	told("again");
	close(other);
	told("the other closed");
	told("again");
	done();
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	signal(SIGPIPE, SIG_IGN);
	reading("a socket of a pair", 1);
	writing("a socket of a pair", 1);
	reading("the reading end of a pipe", 0);
	writing("the writing end of a pipe", 0);
	return 0;
}
