// lowport: the port root is given when it asks for one of the kernel's choosing below 1024 (IP_PORTRANGE_LOW),
// by bind, and for a datagram socket by connect and by a send: as measured by root in a virtual machine
// (macOS 27.2), where a datagram socket's are scattered and so only their range is said.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int one(int six, int type, int how) { // how: 0 bind, 1 connect (UDP), 2 send (UDP)
	int s = socket(six ? AF_INET6 : AF_INET, type, 0), low = 2;
	if (setsockopt(s, six ? IPPROTO_IPV6 : IPPROTO_IP, six ? IPV6_PORTRANGE : IP_PORTRANGE, &low, sizeof low)) return -errno;
	struct sockaddr_storage a = {0};
	socklen_t n = six ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
	a.ss_len = n, a.ss_family = six ? AF_INET6 : AF_INET;
	if (how) {
		if (six) ((struct sockaddr_in6 *)&a)->sin6_addr = in6addr_loopback, ((struct sockaddr_in6 *)&a)->sin6_port = htons(9);
		else ((struct sockaddr_in *)&a)->sin_addr.s_addr = htonl(INADDR_LOOPBACK), ((struct sockaddr_in *)&a)->sin_port = htons(9);
		if (how == 1 ? connect(s, (void *)&a, n) : sendto(s, "x", 1, 0, (void *)&a, n) < 0) return -errno;
	} else if (bind(s, (void *)&a, n)) return -errno;
	n = sizeof a;
	getsockname(s, (void *)&a, &n);
	int port = ntohs(six ? ((struct sockaddr_in6 *)&a)->sin6_port : ((struct sockaddr_in *)&a)->sin_port);
	return port; // the socket is kept, so the next is another
}

int main(void) {
	const char *names[] = {"tcp4", "tcp6", "udp4", "udp6"};
	for (int k = 0; k < 4; k++) {
		int lo = 99999, hi = 0, down = 0, up = 0, last = 0, bad = 0;
		for (int i = 0; i < 40; i++) {
			int port = one(k & 1, k < 2 ? SOCK_STREAM : SOCK_DGRAM, 0);
			if (port < 0) { printf("%s bind: errno %d\n", names[k], -port); bad = 1; break; }
			if (port < lo) lo = port;
			if (port > hi) hi = port;
			if (i && port == last - 1) down++;
			if (i && port == last + 1) up++;
			last = port;
		}
		if (!bad && k < 2) printf("%s bind: 40 ports in 600..1023 %d, each one below the last %d times, one above %d times\n", names[k], lo >= 600 && hi <= 1023, down, up);
		else if (!bad) printf("%s bind: 40 ports in 600..1023 %d\n", names[k], lo >= 600 && hi <= 1023);
	}
	for (int six = 0; six < 2; six++)
		for (int how = 1; how < 3; how++) {
			int port = one(six, SOCK_DGRAM, how);
			printf("udp%d %s: %s %d\n", six ? 6 : 4, how == 1 ? "connect" : "send", port < 0 ? "errno" : "in 600..1023", port < 0 ? -port : port >= 600 && port <= 1023);
		}
	return 0;
}
