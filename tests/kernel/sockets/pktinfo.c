// pktinfo: IP_RECVPKTINFO of a datagram socket of the older Internet: how it is kept, and what
// comes beside a datagram for it, alone and with the other things that may be asked for.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void kept(const char *what, int s) {
	int v = -1;
	socklen_t n = sizeof v;
	int r = getsockopt(s, IPPROTO_IP, IP_RECVPKTINFO, &v, &n);
	printf("%s: %s %d size %d\n", what, r ? strerror(errno) : "kept as", r ? 0 : v, (int)n);
}

static void set(const char *what, int s, int v, socklen_t n) {
	int r = setsockopt(s, IPPROTO_IP, IP_RECVPKTINFO, &v, n);
	printf("%s: %s\n", what, r ? strerror(errno) : "0");
}

static void beside(const char *what, int with, struct in_addr bound) {
	int r = socket(AF_INET, SOCK_DGRAM, 0), s = socket(AF_INET, SOCK_DGRAM, 0), one = 1;
	struct sockaddr_in a = {sizeof a, AF_INET, 0, bound};
	bind(r, (void *)&a, sizeof a);
	socklen_t n = sizeof a;
	getsockname(r, (void *)&a, &n);
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (with & 1) setsockopt(r, IPPROTO_IP, IP_RECVDSTADDR, &one, sizeof one);
	if (with & 2) setsockopt(r, IPPROTO_IP, IP_RECVIF, &one, sizeof one);
	setsockopt(r, IPPROTO_IP, IP_RECVPKTINFO, &one, sizeof one);
	if (with & 4) setsockopt(r, IPPROTO_IP, IP_RECVTTL, &one, sizeof one);
	if (with & 8) setsockopt(r, IPPROTO_IP, IP_RECVTOS, &one, sizeof one);
	sendto(s, "x", 1, 0, (void *)&a, sizeof a);
	char data[8], control[256];
	struct iovec v = {data, sizeof data};
	struct msghdr m = {0};
	m.msg_iov = &v, m.msg_iovlen = 1, m.msg_control = control, m.msg_controllen = sizeof control;
	ssize_t got = recvmsg(r, &m, 0);
	printf("%s: %d byte, %d beside, flags %#x:", what, (int)got, (int)m.msg_controllen, m.msg_flags);
	for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
		printf(" [level %d kind %d length %d:", c->cmsg_level, c->cmsg_type, (int)c->cmsg_len);
		if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO) {
			struct in_pktinfo *i = (void *)CMSG_DATA(c);
			printf(" interface %u", i->ipi_ifindex);
			printf(" from %s", inet_ntoa(i->ipi_spec_dst));
			printf(" to %s", inet_ntoa(i->ipi_addr));
		}
		printf("]");
	}
	printf("\n");
	close(r), close(s);
}

int main(void) {
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	kept("new", s);
	set("to 1", s, 1, 4), kept("then", s);
	set("to 7", s, 7, 4), kept("then", s);
	set("to -1", s, -1, 4), kept("then", s);
	set("to 0", s, 0, 4), kept("then", s);
	set("of 1 byte", s, 1, 1), kept("then", s);
	set("of 2 bytes", s, 1, 2), kept("then", s);
	set("of 0 bytes", s, 1, 0), kept("then", s);
	set("of 8 bytes", s, 1, 8), kept("then", s);
	char small = 0;
	socklen_t n = 1;
	int r = getsockopt(s, IPPROTO_IP, IP_RECVPKTINFO, &small, &n);
	printf("asked into 1 byte: %s size %d value %d\n", r ? strerror(errno) : "0", (int)n, small);
	int six = socket(AF_INET6, SOCK_DGRAM, 0);
	set("of the newer domain, to 1", six, 1, 4), kept("then", six);
	int options[] = {4, 9, 10, 11, 14, 19, 27, 35, 36, 37, 42, 61, 62, 125, 200}; // kpasswdd tells it 27 and 61
	for (unsigned i = 0; i < sizeof options / sizeof *options; i++) {
		int v = 1;
		socklen_t n = sizeof v;
		int r = setsockopt(s, IPPROTO_IPV6, options[i], &v, sizeof v), e = errno;
		int g = getsockopt(s, IPPROTO_IPV6, options[i], &v, &n);
		printf("option %d of the newer domain: set %s, asked %s\n", options[i], r ? strerror(e) : "0", g ? strerror(errno) : "0");
	}
	struct in_addr any = {htonl(INADDR_ANY)}, loop = {htonl(INADDR_LOOPBACK)};
	beside("alone, at every address", 0, any);
	beside("alone, at the loopback", 0, loop);
	beside("with where it was sent", 1, any);
	beside("with the interface", 2, any);
	beside("with the hops", 4, any);
	beside("with the service", 8, any);
	beside("with all", 15, any);
	return 0;
}
