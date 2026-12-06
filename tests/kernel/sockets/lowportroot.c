// Ports below 1024 as root has them: bound at 127.0.0.1 and ::1 as any other port is, a second
// bind refused, listened at and connected to (as measured as root in a virtual machine, macOS 27.2).
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
static int b4(const char *ip, int port, int reuse, int low) {
	int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
	if (reuse) setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, 4);
		struct sockaddr_in a = {sizeof a, AF_INET, htons(port)};
	inet_pton(AF_INET, ip, &a.sin_addr);
	errno = 0;
	int r = bind(s, (void *)&a, sizeof a);
	struct sockaddr_in g = {0}; socklen_t n = sizeof g;
	getsockname(s, (void *)&g, &n);
	int p = ntohs(g.sin_port);
	printf("v4 %s:%d reuse %d low %d -> %d errno %d, name port %s\n", ip, port, reuse, low, r, r ? errno : 0, port ? (p == port ? "same" : p ? "other" : "0") : (p >= 600 && p < 1024 ? "600..1023" : p ? "other" : "0"));
	return s;
}
static int b6(const char *ip, int port, int only, int low) {
	int s = socket(AF_INET6, SOCK_STREAM, 0), one = 1;
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, 4);
	if (only) setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &one, 4);
	struct sockaddr_in6 a = {sizeof a, AF_INET6, htons(port)};
	inet_pton(AF_INET6, ip, &a.sin6_addr);
	errno = 0;
	int r = bind(s, (void *)&a, sizeof a);
	struct sockaddr_in6 g = {0}; socklen_t n = sizeof g;
	getsockname(s, (void *)&g, &n);
	int p = ntohs(g.sin6_port);
	printf("v6 %s:%d only %d low %d -> %d errno %d, name port %s\n", ip, port, only, low, r, r ? errno : 0, port ? (p == port ? "same" : p ? "other" : "0") : (p >= 600 && p < 1024 ? "600..1023" : p ? "other" : "0"));
	return s;
}
int main(void) {
	printf("uid %d\n", getuid());
	int a = b4("127.0.0.1", 700, 0, 0);
	b4("127.0.0.1", 700, 0, 0);
	errno = 0; int r = listen(a, 5); printf("listen %d errno %d\n", r, r ? errno : 0);
	int c = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in to = {sizeof to, AF_INET, htons(700)}; inet_pton(AF_INET, "127.0.0.1", &to.sin_addr);
	errno = 0; r = connect(c, (void *)&to, sizeof to); printf("connect %d errno %d\n", r, r ? errno : 0);
	b4("0.0.0.0", 701, 0, 0);
	b4("127.0.0.1", 1, 0, 0);
	b4("127.0.0.1", 1023, 1, 0);
	b6("::1", 702, 1, 0);
	b6("::", 703, 0, 0);
	b6("::1", 631, 1, 0);
	b4("127.0.0.1", 631, 1, 0);
	// datagram sockets
	for (int k = 0; k < 4; k++) {
		int six = k >= 2, port = k % 2 ? 1023 : 700;
		int u = socket(six ? AF_INET6 : AF_INET, SOCK_DGRAM, 0), u2 = socket(six ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
		struct sockaddr_in a4 = {sizeof a4, AF_INET, htons(port)}; inet_pton(AF_INET, "127.0.0.1", &a4.sin_addr);
		struct sockaddr_in6 a6 = {sizeof a6, AF_INET6, htons(port)}; inet_pton(AF_INET6, "::1", &a6.sin6_addr);
		struct sockaddr *sa = six ? (void *)&a6 : (void *)&a4; socklen_t sl = six ? sizeof a6 : sizeof a4;
		errno = 0; int r = bind(u, sa, sl); int e = errno;
		errno = 0; int r2 = bind(u2, sa, sl); int e2 = errno;
		struct sockaddr_storage g; socklen_t n = sizeof g; getsockname(u, (void *)&g, &n);
		printf("datagram %s:%d -> %d errno %d, name port %s; again -> %d errno %d\n", six ? "::1" : "127.0.0.1", port, r, r ? e : 0, ntohs(((struct sockaddr_in *)&g)->sin_port) == port ? "same" : "other", r2, r2 ? e2 : 0);
		close(u); close(u2);
	}
	return 0;
}
