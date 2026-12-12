// Fill the receive queue and leave a tail in the sender. Test close
// deadlines in hundredths of a second and the fate of all accepted bytes.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int result(int r) { return r < 0 ? -errno : r; }

static long ms(void) {
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return now.tv_sec*1000 + now.tv_nsec/1000000;
}

static int option(int s, int name) {
	int value;
	socklen_t n = sizeof value;
	return getsockopt(s, SOL_SOCKET, name, &value, &n) ? -errno : value;
}

static char buf[65536];

static int fill(int *sender, int *receiver) {
	int l = socket(AF_INET, SOCK_STREAM, 0);
	int s = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in a = {.sin_len=sizeof a, .sin_family=AF_INET, .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
	socklen_t n = sizeof a;
	if (bind(l, (void *)&a, n) || getsockname(l, (void *)&a, &n) || listen(l, 1) ||
	    connect(s, (void *)&a, n) || (*receiver = accept(l, NULL, NULL)) < 0) exit(1);
	close(l);
	if (fcntl(s, F_SETFL, O_NONBLOCK)) exit(2);
	int sent = 0;
	for (int i = 0; i < 128; i++) {
		int wrote = send(s, buf, sizeof buf, 0);
		if (wrote > 0) sent += wrote;
		else if (wrote < 0 && errno == EAGAIN) {
			usleep(100000);
			if (option(s, SO_NWRITE) > 0) break;
		}
		else exit(3);
	}
	if (option(s, SO_NWRITE) <= 0) exit(4);
	*sender = s;
	return sent;
}

static void linger_case(int nonblock, int linger) {
	int s,t;
	int sent = fill(&s,&t);
	struct linger wait = {1, linger};
	if (setsockopt(s, SOL_SOCKET, SO_LINGER, &wait, sizeof wait)) exit(5);
	if (!nonblock && fcntl(s, F_SETFL, 0)) exit(6);
	long start = ms();
	int r = result(close(s));
	long elapsed = ms()-start;
	int got = 0, last;
	while ((last = result(read(t, buf, sizeof buf))) > 0) got += last;
	printf("nonblock %d linger %d close %d waited %d all %d partial %d end %d\n",
	       nonblock, linger, r, elapsed >= 150, got == sent, got > 0 && got < sent, last);
	close(t);
}

struct drain { int fd, total, end; };

static void *reader(void *arg) {
	struct drain *d = arg;
	usleep(100000);
	while ((d->end = result(read(d->fd, buf, sizeof buf))) > 0) d->total += d->end;
	return NULL;
}

static void drain_case(void) {
	int s,t;
	int sent = fill(&s,&t);
	struct linger wait = {1, 200};
	if (setsockopt(s, SOL_SOCKET, SO_LINGER, &wait, sizeof wait) || fcntl(s, F_SETFL, 0)) exit(7);
	struct drain d = {t, 0, 0};
	pthread_t thread;
	if (pthread_create(&thread, NULL, reader, &d)) exit(8);
	long start = ms();
	int r = result(close(s));
	long elapsed = ms()-start;
	if (pthread_join(thread, NULL)) exit(9);
	printf("drain close %d waited %d early %d all %d end %d\n",
	       r, elapsed >= 50, elapsed < 1500, d.total == sent, d.end);
	close(t);
}

static void shutdown_case(int how) {
	int s,t;
	fill(&s,&t);
	int queued = option(s, SO_NWRITE);
	int r = result(shutdown(t, how));
	usleep(100000);
	int first = option(s, SO_ERROR);
	struct pollfd p = {s, POLLIN, 0};
	long start = ms();
	int ready = result(poll(&p, 1, 6800));
	long elapsed = ms()-start;
	int late = option(s, SO_ERROR);
	printf("shutdown %d result %d early %d ready %d delayed %d late %d queued %d write %d\n",
	       how, r, first, ready, elapsed > 3000, late, option(s, SO_NWRITE) == queued, result(write(s, "x", 1)));
	close(s); close(t);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	signal(SIGPIPE, SIG_IGN);
	linger_case(0, 20);
	linger_case(1, 20);
	linger_case(0, 0);
	drain_case();
	shutdown_case(SHUT_RDWR);
	shutdown_case(SHUT_RD);
	return 0;
}
