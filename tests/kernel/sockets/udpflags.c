// Loopback UDP flags, receive queue accounting and half-closes.
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <unistd.h>

static int result(int n) { return n < 0 ? -errno : n; }
static int queued(int s) {
	int n;
	if (ioctl(s, FIONREAD, &n)) exit(2);
	return n;
}
static void ready(int s) {
	struct pollfd fd = {s, POLLIN, 0};
	if (poll(&fd, 1, 500) != 1) exit(6);
}
static void waitMore(int s, int before) {
	for (int i = 0; i < 500; i++) {
		if (queued(s) > before) return;
		usleep(1000);
	}
	exit(8);
}
static int take(int s, int flags, int size) {
	char data[16], control[128];
	struct sockaddr_storage from;
	struct iovec v = {data, size};
	struct msghdr h = {&from, sizeof from, &v, 1, control, sizeof control, 0};
	int n = result(recvmsg(s, &h, flags | MSG_DONTWAIT));
	printf(" recv %d", n);
	if (n >= 0) printf(" name %u control %u flags %x", h.msg_namelen, h.msg_controllen, h.msg_flags);
	return n;
}
static int endpoint(int family, struct sockaddr_storage *where) {
	int s = socket(family, SOCK_DGRAM, 0);
	struct sockaddr_in v4 = {sizeof v4, AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
	struct sockaddr_in6 v6 = {sizeof v6, AF_INET6, 0, 0, IN6ADDR_LOOPBACK_INIT};
	struct sockaddr *a = family == AF_INET ? (void *)&v4 : (void *)&v6;
	socklen_t l = sizeof *where;
	if (bind(s, a, a->sa_len) || getsockname(s, (void *)where, &l)) { perror("bind"); exit(3); }
	return s;
}
static int option(int s, int which) {
	int n;
	socklen_t size = sizeof n;
	if (getsockopt(s, SOL_SOCKET, which, &n, &size)) exit(11);
	return n;
}
static void readiness(int s, int low, int note) {
	if (setsockopt(s, SOL_SOCKET, SO_RCVLOWAT, &low, 4)) exit(12);
	struct pollfd fd = {s, POLLIN, 0};
	struct kevent change, event;
	int k = kqueue();
	EV_SET(&change, s, EVFILT_READ, EV_ADD, note ? NOTE_LOWAT : 0, note, NULL);
	struct timespec now = {0};
	int n = kevent(k, &change, 1, &event, 1, &now);
	printf("low %d note %d queued %d poll %d kqueue %d", low, note, queued(s), poll(&fd, 1, 0), n);
	if (n == 1) printf(" data %ld", (long)event.data);
	puts("");
	close(k);
}
static void probe(int family, int how) {
	struct sockaddr_storage x, y;
	int a = endpoint(family, &x), b = endpoint(family, &y);
	if (!how) {
		if (sendto(a, "abc", 3, 0, (void *)&y, y.ss_len) != 3) exit(7);
		ready(b);
		printf("unconnected queued %d", queued(b));
		take(b, 0, 3);
		for (int i = 0; i < 2; i++) {
			sendto(a, "xy", 2, 0, (void *)&y, y.ss_len);
			ready(b);
			printf(" again %d", queued(b));
			take(b, 0, 2);
		}
		int on = 1, off = 0;
		// SO_TIMESTAMP_CONTINUOUS is private on some SDKs.
		if (setsockopt(b, SOL_SOCKET, 0x40000, &on, 4)) exit(9);
		sendto(a, "xy", 2, 0, (void *)&y, y.ss_len);
		ready(b);
		printf(" continuous %d", queued(b));
		if (setsockopt(b, SOL_SOCKET, 0x40000, &off, 4)) exit(10);
		take(b, 0, 2);
		puts("");
	}
	if (connect(a, (void *)&y, y.ss_len) || connect(b, (void *)&x, x.ss_len)) exit(4);
	if (!how) {
		send(a, "q", 1, 0);
		ready(b);
		int bytes = queued(b);
		readiness(b, bytes, 0);
		readiness(b, 1, bytes + 1);
		readiness(b, bytes + 1, 1);
		printf("connected queued %d", queued(b));
		take(b, 0, 1);
		puts("");
		readiness(b, 1, 0);
		printf("family %d sendto %d\n", family, result(sendto(a, "x", 1, 0, (void *)&y, y.ss_len)));
		for (int i = 0; i < 32; i++) {
			unsigned flag = 1u << i;
			int sent = result(send(a, "xy", 2, flag));
			printf("%x sent %d", flag, sent);
			if (sent < 0 && send(a, "xy", 2, 0) != 2) exit(5);
			ready(b);
			take(b, flag, 1);
			if (queued(b)) take(b, 0, 2);
			puts("");
		}
		take(b, MSG_PEEK, 0);
		puts("");
		int on = 1, off = 0;
		send(a, "", 0, 0);
		ready(b);
		int empty = queued(b);
		printf("empty %d", empty);
		setsockopt(b, SOL_SOCKET, SO_TIMESTAMP, &on, 4);
		send(a, "abc", 3, 0);
		waitMore(b, empty);
		printf(" with stamp %d", queued(b));
		take(b, MSG_PEEK, 2);
		setsockopt(b, SOL_SOCKET, SO_TIMESTAMP, &off, 4);
		take(b, 0, 2);
		printf(" left %d", queued(b));
		take(b, 0, 2);
		puts("");
		int buf = 131072;
		printf("buffer %d\n", result(setsockopt(a, SOL_SOCKET, SO_SNDBUF, &buf, 4)));
		static char big[131073];
		int sizes[] = {9217, 65507, 65508, 65527, 65528, 131072, 131073};
		for (int i = 0; i < 7; i++) {
			int n = result(send(a, big, sizes[i], 0));
			printf("size %d sent %d", sizes[i], n);
			if (n >= 0) {
				struct pollfd fd = {b, POLLIN, 0};
				poll(&fd, 1, 100);
			}
			take(b, 0, 1);
			puts("");
		}
	}
	send(a, "hi", 2, 0);
	ready(b);
	printf("shutdown %d queued %d", how, queued(b));
	printf(" invalid %d", result(shutdown(b, 3)));
	printf(" result %d", result(shutdown(b, how)));
	printf(" buffer %d low %d", option(b, SO_RCVBUF), option(b, SO_RCVLOWAT));
	int before = queued(b);
	printf(" queued %d", before);
	printf(" send %d", result(send(a, "abc", 3, 0)));
	if (how == SHUT_WR) {
		waitMore(b, before);
	}
	printf(" reply %d", result(send(b, "a", 1, 0)));
	take(b, MSG_PEEK, 3);
	take(b, 0, 3);
	take(b, 0, 3);
	printf(" both %d", result(shutdown(b, SHUT_RDWR)));
	printf(" rd %d", result(shutdown(b, SHUT_RD)));
	printf(" wr %d\n", result(shutdown(b, SHUT_WR)));
	if (!how) {
		ready(a);
		close(b);
		printf("closed send %d", result(send(a, "x", 1, 0)));
		ready(a);
		take(a, MSG_PEEK, 0);
		take(a, 0, 1);
		ready(a);
		take(a, MSG_PEEK, 0);
		take(a, 0, 1);
		take(a, 0, 1);
		puts("");
		close(a);
		return;
	}
	close(a);
	close(b);
}
static void mapped(void) {
	struct sockaddr_storage x;
	int a = endpoint(AF_INET, &x), b = socket(AF_INET6, SOCK_DGRAM, 0);
	struct sockaddr_in6 v6 = {sizeof v6, AF_INET6, 0, 0, IN6ADDR_ANY_INIT};
	v6.sin6_addr.s6_addr[10] = v6.sin6_addr.s6_addr[11] = 255;
	v6.sin6_addr.s6_addr[12] = 127;
	v6.sin6_addr.s6_addr[15] = 1;
	socklen_t size = sizeof v6;
	if (bind(b, (void *)&v6, size) || getsockname(b, (void *)&v6, &size)) exit(13);
	struct sockaddr_in dst = {sizeof dst, AF_INET, v6.sin6_port, {htonl(INADDR_LOOPBACK)}};
	for (int i = 0; i < 2; i++) {
		if (sendto(a, "xy", 2, 0, (void *)&dst, sizeof dst) != 2) exit(14);
		ready(b);
		printf("mapped queued %d", queued(b));
		take(b, 0, 2);
		puts("");
	}
	close(a);
	close(b);
}
int main(void) {
	mapped();
	signal(SIGPIPE, SIG_IGN);
	for (int how = 0; how <= 2; how++) {
		probe(AF_INET, how);
		probe(AF_INET6, how);
	}
	return 0;
}
