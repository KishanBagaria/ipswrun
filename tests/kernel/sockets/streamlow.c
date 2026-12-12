// SO_RCVLOWAT affects readiness and the initial wait for a stream record.
// A short read can succeed while a longer one would block.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int get(int fd, int opt) {
	int value;
	socklen_t len = sizeof value;
	if (getsockopt(fd, SOL_SOCKET, opt, &value, &len) || len != sizeof value) exit(1);
	return value;
}

static int set(int fd, int opt, int value) {
	return setsockopt(fd, SOL_SOCKET, opt, &value, sizeof value) ? -errno : 0;
}

static int take(int fd, int len, int flags) {
	char buf[16];
	int n = flags < 0 ? read(fd, buf, len) : recv(fd, buf, len, flags);
	return n < 0 ? -errno : n;
}

static int event(int q, int r, int flags, int low) {
	struct kevent k, out;
	EV_SET(&k, r, EVFILT_READ, flags, low ? NOTE_LOWAT : 0, low, NULL);
	int n = kevent(q, flags ? &k : NULL, flags ? 1 : 0, &out, 1, &(struct timespec){0});
	if (n < 0 || (n && (out.flags & EV_ERROR))) exit(21);
	return n ? (int)out.data : -1;
}

static int watch(int fd, int low) {
	int q = kqueue();
	int result = event(q, fd, EV_ADD, low);
	close(q);
	return result;
}

static void report(const char *label, int fd) {
	fd_set r;
	FD_ZERO(&r);
	FD_SET(fd, &r);
	struct pollfd p = {fd, POLLIN, 0};
	int ready = select(fd+1, &r, NULL, NULL, &(struct timeval){0});
	if (ready < 0 || poll(&p, 1, 0) < 0) exit(3);
	printf("%s buffer %d low %d queued %d select %d poll %x kqueue %d/%d/%d\n", label,
	       get(fd, SO_RCVBUF), get(fd, SO_RCVLOWAT), get(fd, SO_NREAD), ready, p.revents,
	       watch(fd, 0), watch(fd, 1), watch(fd, 9));
}

static void rearm(int clear) {
	int pair[2], q = kqueue();
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) || q < 0) exit(22);
	int r = pair[0], w = pair[1];
	if (set(r, SO_RCVLOWAT, 5) || write(w, "abc", 3) != 3) exit(23);
	printf("clear %d initial %d", clear, event(q, r, EV_ADD | (clear ? EV_CLEAR : 0), 0));
	if (set(r, SO_RCVLOWAT, 3)) exit(24);
	printf(" lower %d", event(q, r, 0, 0));
	if (write(w, "d", 1) != 1) exit(25);
	printf(" write %d", event(q, r, 0, 0));
	printf(" repeat %d", event(q, r, 0, 0));
	if (set(r, SO_RCVLOWAT, 5)) exit(26);
	printf(" raise %d", event(q, r, 0, 0));
	if (set(r, SO_RCVLOWAT, 3)) exit(27);
	printf(" lower %d", event(q, r, 0, 0));
	printf(" readd %d", event(q, r, EV_ADD, 0));
	printf(" high %d", event(q, r, EV_ADD, 6));
	printf(" enable %d\n", event(q, r, EV_ENABLE, 1));
	close(q);
	close(r);
	close(w);
}

static void delayed(int flags, int nonblock, int high) {
	int pair[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) exit(4);
	int r = pair[0], w = pair[1];
	if (set(r, SO_RCVBUF, high) || set(r, SO_RCVLOWAT, 5)) exit(5);
	if (nonblock && fcntl(r, F_SETFL, O_NONBLOCK)) exit(6);
	if (write(w, "abc", 3) != 3) exit(7);
	pid_t child = fork();
	if (child < 0) exit(8);
	if (!child) {
		usleep(20000);
		if (write(w, "def", 3) != 3 || shutdown(w, SHUT_WR)) _exit(1);
		_exit(0);
	}
	int n = take(r, 6, flags), status;
	if (waitpid(child, &status, 0) != child || status) exit(9);
	printf("delayed flags %x nonblock %d buffer %d received %d left %d\n",
	       flags, nonblock, high, n, get(r, SO_NREAD));
	close(r);
	close(w);
}

int main(void) {
	int pair[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 10;
	int r = pair[0], w = pair[1];
	if (fcntl(r, F_SETFL, O_NONBLOCK)) return 11;
	int values[] = {0, -1, 1000000, 5};
	for (int i = 0; i < 4; i++) {
		int v[2] = {values[i], 0};
		int n = setsockopt(r, SOL_SOCKET, SO_RCVLOWAT, v, sizeof v) ? -errno : 0;
		printf("set %d result %d low %d\n", v[0], n, get(r, SO_RCVLOWAT));
	}
	if (write(w, "abc", 3) != 3) return 12;
	report("below", r);
	printf("peek %d dontwait %d nbio %d waitall %d\n", take(r, 6, MSG_PEEK),
	       take(r, 6, MSG_PEEK | MSG_DONTWAIT), take(r, 6, MSG_PEEK | 0x20000), take(r, 6, MSG_PEEK | MSG_WAITALL));
	int first = take(r, 6, -1), second = take(r, 2, -1);
	printf("read %d short %d\n", first, second);
	if (write(w, "defg", 4) != 4) return 13;
	report("threshold", r);
	printf("waitall above threshold %d\n", take(r, 6, MSG_WAITALL));
	if (set(r, SO_RCVBUF, 2)) return 14;
	report("shrunk", r);
	if (set(r, SO_RCVBUF, 7)) return 15;
	report("grown", r);
	printf("read above threshold %d\n", take(r, 10, -1));
	if (write(w, "x", 1) != 1 || shutdown(w, SHUT_WR)) return 16;
	report("peer shutdown", r);
	printf("last byte %d\n", take(r, 8, 0));
	report("eof", r);
	close(r);
	close(w);

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 17;
	r = pair[0];
	if (set(r, SO_RCVLOWAT, 5) || shutdown(r, SHUT_RD) || set(r, SO_RCVLOWAT, 4)) return 18;
	printf("flushed %d", get(r, SO_RCVLOWAT));
	if (set(r, SO_RCVBUF, 40)) return 19;
	printf(" resized %d", get(r, SO_RCVLOWAT));
	if (set(r, SO_RCVLOWAT, 4)) return 20;
	printf(" reset %d\n", get(r, SO_RCVLOWAT));
	close(pair[0]);
	close(pair[1]);
	rearm(0);
	rearm(1);
	delayed(0, 0, 8);
	delayed(MSG_WAITALL, 0, 8);
	delayed(MSG_WAITALL, 1, 2);
	delayed(MSG_WAITALL | MSG_DONTWAIT, 1, 8);
	return 0;
}
