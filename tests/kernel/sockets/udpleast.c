// SO_RCVLOWAT and SO_SNDLOWAT of a datagram socket of the Internet (as measured on macOS 27.2.1).
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <poll.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
static void get(const char *w, int s, int o) { int v = -1; socklen_t n = 4; int r = getsockopt(s, SOL_SOCKET, o, &v, &n); printf("  %s: %d (%d errno %d)\n", w, v, r, r ? errno : 0); }
static void set(int s, int o, int v, int n) { errno = 0; int r = setsockopt(s, SOL_SOCKET, o, &v, n); printf("  set %d (%d bytes): %d errno %d\n", v, n, r, r ? errno : 0); }
int main(void) {
	for (int six = 0; six < 2; six++) {
		int s = socket(six ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
		printf("%s: SO_RCVLOWAT\n", six ? "the newer domain" : "the older domain");
		get("at first", s, SO_RCVLOWAT);
		int vals[] = {1, 0, 100, -1, 1 << 30, 16}; 
		for (int i = 0; i < 6; i++) { set(s, SO_RCVLOWAT, vals[i], 4); get("then", s, SO_RCVLOWAT); }
		set(s, SO_RCVLOWAT, 5, 3); get("then", s, SO_RCVLOWAT);
		printf("%s: SO_SNDLOWAT\n", six ? "the newer domain" : "the older domain");
		get("at first", s, SO_SNDLOWAT);
		for (int i = 0; i < 6; i++) { set(s, SO_SNDLOWAT, vals[i], 4); get("then", s, SO_SNDLOWAT); }
		close(s);
	}
	// what a socket told to wait for 16 bytes says of one of 5
	int r = socket(AF_INET, SOCK_DGRAM, 0), s = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in a = {sizeof a, AF_INET}; inet_pton(AF_INET, "127.0.0.1", &a.sin_addr); bind(r, (void *)&a, sizeof a); socklen_t n = sizeof a; getsockname(r, (void *)&a, &n);
	int v = 16; setsockopt(r, SOL_SOCKET, SO_RCVLOWAT, &v, 4);
	sendto(s, "hello", 5, 0, (void *)&a, sizeof a);
	struct pollfd f = {r, POLLIN}; printf("told to wait for 16, with 5 there: poll %d\n", poll(&f, 1, 200));
	char b[32]; printf("  a receive that does not wait: %zd\n", recv(r, b, 32, MSG_DONTWAIT));
	int kq = kqueue(); struct kevent e, o; EV_SET(&e, r, EVFILT_READ, EV_ADD, 0, 0, 0); kevent(kq, &e, 1, NULL, 0, NULL);
	struct timespec t = {0, 200000000};
	sendto(s, "hello", 5, 0, (void *)&a, sizeof a);
	int g = kevent(kq, NULL, 0, &o, 1, &t); printf("told to wait for 16, with 5 there: a kqueue says %d", g); if (g > 0) printf(", data %ld", (long)o.data); printf("\n");
	return 0;
}
