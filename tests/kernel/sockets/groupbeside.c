// What comes beside a datagram sent to a group on the loopback, and which sockets in the group
// get it (as measured on macOS 27.2.1).
#define __APPLE_USE_RFC_3542
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <poll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <net/if_dl.h>
static unsigned lo;
static void beside(const char *who, int s) {
	struct pollfd f = {s, POLLIN};
	if (poll(&f, 1, 200) <= 0) { printf("  %s got nothing\n", who); return; }
	char b[64], c[256]; struct sockaddr_storage a; struct iovec v = {b, sizeof b};
	struct msghdr m = {&a, sizeof a, &v, 1, c, sizeof c, 0};
	ssize_t r = recvmsg(s, &m, 0);
	printf("  %s got %zd bytes, flags %#x", who, r, m.msg_flags);
	for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
		unsigned char *d = CMSG_DATA(h); char ip[64];
		if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_RECVDSTADDR) printf("; sent to %s", inet_ntop(AF_INET, d, ip, sizeof ip));
		else if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_RECVIF) { struct sockaddr_dl *l = (void *)d; printf("; by interface %s (%u bytes)", l->sdl_index == lo ? "lo0" : "another", h->cmsg_len); }
		else if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_RECVTTL) printf("; ttl %u", d[0]);
		else if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == IPV6_PKTINFO) { struct in6_pktinfo *i = (void *)d; printf("; sent to %s by interface %s", inet_ntop(AF_INET6, &i->ipi6_addr, ip, sizeof ip), i->ipi6_ifindex == lo ? "lo0" : "another"); }
		else if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == IPV6_HOPLIMIT) printf("; hops %d", *(int *)d);
		else printf("; level %d kind %d", h->cmsg_level, h->cmsg_type);
	}
	printf("\n");
}
int main(void) {
	lo = if_nametoindex("lo0"); int one = 1; struct ip_mreq m;
	inet_pton(AF_INET, "224.0.0.251", &m.imr_multiaddr); inet_pton(AF_INET, "127.0.0.1", &m.imr_interface);
	int r = socket(AF_INET, SOCK_DGRAM, 0); setsockopt(r, SOL_SOCKET, SO_REUSEPORT, &one, 4);
	struct sockaddr_in a = {sizeof a, AF_INET}; bind(r, (void *)&a, sizeof a); socklen_t n = sizeof a; getsockname(r, (void *)&a, &n); int P = a.sin_port;
	setsockopt(r, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m);
	setsockopt(r, IPPROTO_IP, IP_RECVDSTADDR, &one, 4); setsockopt(r, IPPROTO_IP, IP_RECVIF, &one, 4); setsockopt(r, IPPROTO_IP, IP_RECVTTL, &one, 4);
	// one bound to 127.0.0.1 at the port, and one connected to nobody in particular
	int rl = socket(AF_INET, SOCK_DGRAM, 0); setsockopt(rl, SOL_SOCKET, SO_REUSEPORT, &one, 4);
	struct sockaddr_in l = {sizeof l, AF_INET, P}; inet_pton(AF_INET, "127.0.0.1", &l.sin_addr);
	printf("bind to 127.0.0.1 at the port: %d\n", bind(rl, (void *)&l, sizeof l));
	printf("it joins: %d\n", setsockopt(rl, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m));
	struct sockaddr_in to = {sizeof to, AF_INET, P}; inet_pton(AF_INET, "224.0.0.251", &to.sin_addr);
	int s = socket(AF_INET, SOCK_DGRAM, 0); setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &l.sin_addr, 4);
	printf("sent by one with no port: %zd\n", sendto(s, "hello", 5, 0, (void *)&to, sizeof to));
	beside("who joined, at every address", r); beside("who joined, at 127.0.0.1", rl);
	unsigned char ttl = 7; setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, 1);
	printf("sent to go 7 far: %zd\n", sendto(s, "hello", 5, 0, (void *)&to, sizeof to));
	beside("who joined, at every address", r);
	int sl = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in l0 = l; l0.sin_port = 0; bind(sl, (void *)&l0, sizeof l0); setsockopt(sl, IPPROTO_IP, IP_MULTICAST_IF, &l.sin_addr, 4);
	printf("sent by one bound to 127.0.0.1: %zd\n", sendto(sl, "hello", 5, 0, (void *)&to, sizeof to));
	beside("who joined, at every address", r);
	printf("the newer domain\n");
	int r6 = socket(AF_INET6, SOCK_DGRAM, 0); setsockopt(r6, SOL_SOCKET, SO_REUSEPORT, &one, 4); setsockopt(r6, IPPROTO_IPV6, IPV6_V6ONLY, &one, 4);
	struct sockaddr_in6 a6 = {sizeof a6, AF_INET6}; bind(r6, (void *)&a6, sizeof a6); n = sizeof a6; getsockname(r6, (void *)&a6, &n);
	struct ipv6_mreq m6; inet_pton(AF_INET6, "ff02::fb", &m6.ipv6mr_multiaddr); m6.ipv6mr_interface = lo;
	setsockopt(r6, IPPROTO_IPV6, IPV6_JOIN_GROUP, &m6, sizeof m6);
	setsockopt(r6, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, 4); setsockopt(r6, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &one, 4);
	struct sockaddr_in6 to6 = {sizeof to6, AF_INET6, a6.sin6_port}; inet_pton(AF_INET6, "ff02::fb", &to6.sin6_addr); to6.sin6_scope_id = lo;
	int s6 = socket(AF_INET6, SOCK_DGRAM, 0); struct sockaddr_in6 b6 = {sizeof b6, AF_INET6}; inet_pton(AF_INET6, "::1", &b6.sin6_addr); bind(s6, (void *)&b6, sizeof b6);
	printf("sent by one bound to ::1: %zd\n", sendto(s6, "hello", 5, 0, (void *)&to6, sizeof to6));
	beside("who joined", r6);
	to6.sin6_scope_id = 0;
	int hops = 9; setsockopt(s6, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, 4); setsockopt(s6, IPPROTO_IPV6, IPV6_MULTICAST_IF, &lo, 4);
	printf("told the loopback and to go 9 far: %zd\n", sendto(s6, "hello", 5, 0, (void *)&to6, sizeof to6));
	beside("who joined", r6);
	hops = 0; setsockopt(s6, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &hops, 4);
	printf("not to come back: %zd\n", sendto(s6, "hello", 5, 0, (void *)&to6, sizeof to6));
	beside("who joined", r6);
	return 0;
}
