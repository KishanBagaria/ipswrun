// Noncanonical tty input. VMIN is a queue threshold even for a short
// buffer. VTIME counts tenths of a second from read or from each byte.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/uio.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <util.h>

static int m, s;
static int result(int r) { return r < 0 ? -errno : r; }

static long ms(void) {
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return now.tv_sec*1000 + now.tv_nsec/1000000;
}

static void settings(int least, int timeout) {
	struct termios t;
	if (tcgetattr(s, &t)) exit(1);
	cfmakeraw(&t);
	t.c_cc[VMIN] = least;
	t.c_cc[VTIME] = timeout;
	if (tcsetattr(s, TCSANOW, &t)) exit(2);
}

static int pending(void) {
	int n;
	if (ioctl(s, FIONREAD, &n)) exit(3);
	return n;
}

static void readiness(int least, int timeout, int n) {
	settings(least, timeout);
	if (fcntl(s, F_SETFL, O_NONBLOCK)) exit(4);
	if (n && write(m, "abc", n) != n) exit(5);
	struct pollfd p = {s, POLLIN, 0};
	int r = result(poll(&p, 1, 0));
	fd_set set;
	FD_ZERO(&set);
	FD_SET(s, &set);
	struct timeval now = {0};
	int selected = result(select(s+1, &set, NULL, NULL, &now));
	struct kevent change, event;
	int kq = kqueue();
	EV_SET(&change, s, EVFILT_READ, EV_ADD, 0, 0, NULL);
	int events = result(kevent(kq, &change, 1, &event, 1, &(struct timespec){0}));
	close(kq);
	char data[8] = {0};
	printf("min %d time %d n %d pending %d poll %d select %d kq %d/%lld",
	       least, timeout, n, pending(), r, selected, events, events == 1 ? (long long)event.data : 0);
	int got = result(read(s, data, sizeof data));
	printf(" nonblock %d '%s'\n", got, data);
}

enum { none, one, two, lower };

static void *writer(void *arg) {
	int how = *(int *)arg;
	usleep(120000);
	if (how == lower) settings(1, 0);
	else if (write(m, "b", 1) != 1) exit(6);
	if (how == two) {
		usleep(120000);
		if (write(m, "c", 1) != 1) exit(7);
	}
	return NULL;
}

static void blocking(int least, int timeout, int prefill, int how, int room, int threshold_ms) {
	settings(least, timeout);
	if (fcntl(s, F_SETFL, 0)) exit(8);
	if (prefill && write(m, "a", 1) != 1) exit(9);
	pthread_t thread;
	if (how && pthread_create(&thread, NULL, writer, &how)) exit(10);
	long start = ms();
	char data[8] = {0};
	struct iovec parts[] = {{data, 1}, {data+1, sizeof data-1}};
	int got = result(room == 8 ? readv(s, parts, 2) : read(s, data, room));
	long elapsed = ms() - start;
	if (how && pthread_join(thread, NULL)) exit(11);
	printf("min %d time %d prefill %d writer %d room %d got %d '%s' waited %d pending %d\n",
	       least, timeout, prefill, how, room, got, data, elapsed >= threshold_ms, pending());
	if (tcflush(s, TCIFLUSH)) exit(12);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	if (openpty(&m, &s, NULL, NULL, NULL)) return 13;
	for (int least = 0; least <= 3; least += 3)
		for (int timeout = 0; timeout <= 1; timeout++)
			for (int n = 0; n <= 3; n++) readiness(least, timeout, n);
	// Compare elapsed time to a lower bound with scheduling slack.
	// The last inter-byte test distinguishes a restarted timer (440ms)
	// from a timer that only starts on the first byte (320ms).
	blocking(0, 0, 0, none, 8, 80);
	blocking(0, 0, 1, none, 8, 80);
	blocking(0, 2, 0, none, 8, 160);
	blocking(0, 4, 0, one, 8, 80);
	blocking(3, 0, 1, two, 1, 190);
	blocking(3, 0, 1, two, 8, 190);
	blocking(3, 2, 1, none, 8, 160);
	blocking(3, 2, 0, one, 8, 280);
	blocking(3, 2, 1, two, 8, 190);
	blocking(4, 2, 0, two, 8, 390);
	blocking(3, 0, 1, lower, 8, 80);
	close(s); close(m);
	return 0;
}
