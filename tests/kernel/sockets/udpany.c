// A datagram sent to no address (0.0.0.0, or :: of the newer domain), as the resolver sends one
// where no server is named: there is no way there (EHOSTUNREACH) and nobody hears it, where a
// socket connected to no address is connected to this machine. The same on two Macs of
// different networks.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static void heard(const char *what, int s) {
	char b[64]; struct sockaddr_storage f; socklen_t l = sizeof f; usleep(50000);
	errno = 0; long r = recvfrom(s, b, sizeof b, 0, (struct sockaddr *)&f, &l);
	char from[64] = "";
	if (r >= 0) { if (f.ss_family == AF_INET) inet_ntop(AF_INET, &((struct sockaddr_in *)&f)->sin_addr, from, sizeof from); else inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&f)->sin6_addr, from, sizeof from); }
	int lo = !strcmp(from, "127.0.0.1") || !strcmp(from, "::1");
	printf("  %s hears: %ld (errno %d)%s\n", what, r, r < 0 ? errno : 0, r < 0 ? "" : lo ? ", from this machine's own address" : ", from another of its addresses");
}
int main(void) {
	// the older domain
	int a = socket(AF_INET, SOCK_DGRAM, 0), lo = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
	fcntl(a, F_SETFL, O_NONBLOCK); fcntl(lo, F_SETFL, O_NONBLOCK); fcntl(b, F_SETFL, O_NONBLOCK);
	struct sockaddr_in any = {sizeof any, AF_INET, 0, {0}}, at; socklen_t l = sizeof at;
	bind(a, (struct sockaddr *)&any, sizeof any); getsockname(a, (struct sockaddr *)&at, &l);
	struct sockaddr_in to = {sizeof to, AF_INET, at.sin_port, {0}};
	errno = 0; long r = sendto(b, "x", 1, 0, (struct sockaddr *)&to, sizeof to);
	printf("a datagram to 0.0.0.0, a port bound at every address: %ld (errno %d)\n", r, r < 0 ? errno : 0); heard("the one bound", a);
	struct sockaddr_in l4 = {sizeof l4, AF_INET, 0, {htonl(INADDR_LOOPBACK)}}; bind(lo, (struct sockaddr *)&l4, sizeof l4); l = sizeof at; getsockname(lo, (struct sockaddr *)&at, &l);
	to.sin_port = at.sin_port; errno = 0; r = sendto(b, "x", 1, 0, (struct sockaddr *)&to, sizeof to);
	printf("to 0.0.0.0, a port bound at 127.0.0.1: %ld (errno %d)\n", r, r < 0 ? errno : 0); heard("the one bound", lo);
	to.sin_port = htons(9); errno = 0; r = sendto(b, "x", 1, 0, (struct sockaddr *)&to, sizeof to);
	printf("to 0.0.0.0, a port nobody has: %ld (errno %d)\n", r, r < 0 ? errno : 0); heard("the sender", b);
	l = sizeof at; getsockname(b, (struct sockaddr *)&at, &l); printf("  the sender's own address is %s, and it has %s\n", at.sin_addr.s_addr == 0 ? "every address" : at.sin_addr.s_addr == htonl(INADDR_LOOPBACK) ? "127.0.0.1" : "another", at.sin_port ? "a port" : "no port");
	int c = socket(AF_INET, SOCK_DGRAM, 0); fcntl(c, F_SETFL, O_NONBLOCK); errno = 0; r = connect(c, (struct sockaddr *)&to, sizeof to); printf("connect to 0.0.0.0 port 9: %ld (errno %d)\n", r, r < 0 ? errno : 0);
	l = sizeof at; getpeername(c, (struct sockaddr *)&at, &l); printf("  its peer is %s\n", at.sin_addr.s_addr == 0 ? "0.0.0.0" : at.sin_addr.s_addr == htonl(INADDR_LOOPBACK) ? "127.0.0.1" : "another");
	errno = 0; r = send(c, "x", 1, 0); printf("  a send: %ld (errno %d)\n", r, r < 0 ? errno : 0); heard("the connected", c);
	// the newer domain
	int a6 = socket(AF_INET6, SOCK_DGRAM, 0), b6 = socket(AF_INET6, SOCK_DGRAM, 0); fcntl(a6, F_SETFL, O_NONBLOCK); fcntl(b6, F_SETFL, O_NONBLOCK);
	struct sockaddr_in6 any6 = {sizeof any6, AF_INET6}, at6; l = sizeof at6;
	bind(a6, (struct sockaddr *)&any6, sizeof any6); getsockname(a6, (struct sockaddr *)&at6, &l);
	struct sockaddr_in6 to6 = {sizeof to6, AF_INET6, at6.sin6_port};
	errno = 0; r = sendto(b6, "x", 1, 0, (struct sockaddr *)&to6, sizeof to6);
	printf("a datagram to ::, a port bound at every address: %ld (errno %d)\n", r, r < 0 ? errno : 0); heard("the one bound", a6);
	to6.sin6_port = htons(9); errno = 0; r = sendto(b6, "x", 1, 0, (struct sockaddr *)&to6, sizeof to6);
	printf("to ::, a port nobody has: %ld (errno %d)\n", r, r < 0 ? errno : 0); heard("the sender", b6);
	l = sizeof at6; getsockname(b6, (struct sockaddr *)&at6, &l); printf("  the sender has %s\n", at6.sin6_port ? "a port" : "no port");
	int d = socket(AF_INET, SOCK_DGRAM, 0); to.sin_port = htons(9); errno = 0; r = sendto(d, "x", 1, 0, (struct sockaddr *)&to, sizeof to); l = sizeof at; getsockname(d, (struct sockaddr *)&at, &l);
	printf("the first thing a socket does, a datagram to 0.0.0.0: %ld (errno %d), and it has %s\n", r, r < 0 ? errno : 0, at.sin_port ? "a port" : "no port");
	return 0;
}
