// What a socket sends to a group by a virtual Mac's network card, of both domains, as multicast
// DNS does (mDNSResponder, by en0): the interface told by its number and said back by its
// address, groups joined on it, and the copy of what is sent that comes back to the sender, with
// what is said beside it; or none, of a group it is not in or once it is told not to. A group
// joined on no interface is joined on en0; a socket with no port sends too, and one bound to an
// interface, the loopback's, gets the copy of what is sent to a group it is in on en0. Another
// port than multicast DNS's, so that a Mac's own mDNSResponder takes no part. What differs from
// one network to another (the address leased, the interface's number and hardware address) is
// said only as being en0's. Measured in a virtual machine of macOS 27.3 (Virtualization's NAT
// network); run with --network on a VirtualMac2,1. It waits up to a minute for en0's addresses.
#define __APPLE_USE_RFC_3542 1
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/uio.h>
#include <unistd.h>

#define PORT 5399

static unsigned en0;
static struct in_addr mine;
static struct in6_addr linklocal;
static unsigned char mac[6];

static const char *said(long r) {
	static char b[8][64];
	static int n;
	char *s = b[n++ & 7];
	snprintf(s, 64, "%s", r < 0 ? strerror(errno) : "done");
	return s;
}

static int addressed(void) {
	struct ifaddrs *list, *i;
	int four = 0, six = 0;
	if (getifaddrs(&list) != 0)
		return 0;
	for (i = list; i; i = i->ifa_next) {
		if (strcmp(i->ifa_name, "en0") || !i->ifa_addr)
			continue;
		if (i->ifa_addr->sa_family == AF_INET)
			mine = ((struct sockaddr_in *)i->ifa_addr)->sin_addr, four = 1;
		if (i->ifa_addr->sa_family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&((struct sockaddr_in6 *)i->ifa_addr)->sin6_addr))
			linklocal = ((struct sockaddr_in6 *)i->ifa_addr)->sin6_addr, six = 1;
	}
	freeifaddrs(list);
	return four && six;
}

// beside says what came beside a datagram, en0's number, address and hardware address as such.
static void beside(struct msghdr *mh) {
	for (struct cmsghdr *c = CMSG_FIRSTHDR(mh); c; c = CMSG_NXTHDR(mh, c)) {
		unsigned char *d = CMSG_DATA(c);
		char text[64];
		if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVDSTADDR)
			printf("    sent to %s\n", inet_ntop(AF_INET, d, text, sizeof text));
		else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVIF) {
			struct sockaddr_dl *l = (struct sockaddr_dl *)d;
			printf("    came by a link address of %d bytes: %s's number %d, type %d, name %.*s, address of %d bytes %s, %d of a selector\n", l->sdl_len, l->sdl_index == en0 ? "en0" : "not en0",
			       l->sdl_index == en0, l->sdl_type, l->sdl_nlen, l->sdl_data, l->sdl_alen, l->sdl_alen == 6 && !memcmp(LLADDR(l), mac, 6) ? "en0's" : "another", l->sdl_slen);
		} else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVTTL)
			printf("    time to live %d\n", d[0]);
		else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO) {
			struct in_pktinfo *pi = (struct in_pktinfo *)d;
			printf("    by %s, its own address %s, sent to %s\n", pi->ipi_ifindex == en0 ? "en0" : "another", pi->ipi_spec_dst.s_addr ? "some" : "none", inet_ntop(AF_INET, &pi->ipi_addr, text, sizeof text));
		} else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO) {
			struct in6_pktinfo *pi = (struct in6_pktinfo *)d;
			printf("    sent to %s by %s\n", inet_ntop(AF_INET6, &pi->ipi6_addr, text, sizeof text), pi->ipi6_ifindex == en0 ? "en0" : "another");
		} else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_HOPLIMIT)
			printf("    hops %d\n", *(int *)d);
		else
			printf("    level %d, kind %d, of %u bytes\n", c->cmsg_level, c->cmsg_type, c->cmsg_len);
	}
}

static void back(int s) {
	usleep(200000);
	int got = 0;
	for (;;) {
		char buf[256], cbuf[512];
		struct sockaddr_storage ss;
		struct iovec iov = {buf, sizeof buf};
		struct msghdr mh = {&ss, sizeof ss, &iov, 1, cbuf, sizeof cbuf, 0};
		ssize_t n = recvmsg(s, &mh, MSG_DONTWAIT);
		if (n < 0)
			break;
		got++;
		if (ss.ss_family == AF_INET) {
			struct sockaddr_in *a = (void *)&ss;
			printf("  came back: %zd bytes from %s at %s\n", n, a->sin_addr.s_addr == mine.s_addr ? "en0's address" : "elsewhere", ntohs(a->sin_port) == PORT ? "its own port" : "another port");
		} else {
			struct sockaddr_in6 *a = (void *)&ss;
			printf("  came back: %zd bytes from %s, of en0's scope %d, at %s\n", n, !memcmp(&a->sin6_addr, &linklocal, 16) ? "en0's link-local address" : "elsewhere", a->sin6_scope_id == en0,
			       ntohs(a->sin6_port) == PORT ? "its own port" : "another port");
		}
		beside(&mh);
	}
	if (!got)
		printf("  nothing came back\n");
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	for (int i = 0; i < 60 && !addressed(); i++)
		sleep(1);
	en0 = if_nametoindex("en0");
	if (!en0 || !mine.s_addr) {
		printf("en0 has no address\n");
		return 1;
	}
	struct ifaddrs *list, *i;
	getifaddrs(&list);
	for (i = list; i; i = i->ifa_next)
		if (!strcmp(i->ifa_name, "en0") && i->ifa_addr && i->ifa_addr->sa_family == AF_LINK)
			memcpy(mac, LLADDR((struct sockaddr_dl *)i->ifa_addr), 6);
	freeifaddrs(list);
	int s = socket(AF_INET, SOCK_DGRAM, 0), one = 1;
	struct ifreq ifr = {0};
	strcpy(ifr.ifr_name, "en0");
	long r = ioctl(s, SIOCGIFWAKEFLAGS, &ifr);
	printf("what wakes the machine by en0: %s, %#x\n", said(r), ifr.ifr_wake_flags);

	setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, 4);
	struct sockaddr_in a = {sizeof a, AF_INET, htons(PORT)};
	printf("a socket of the older domain at every address: %s\n", said(bind(s, (void *)&a, sizeof a)));
	setsockopt(s, IPPROTO_IP, IP_RECVDSTADDR, &one, 4);
	setsockopt(s, IPPROTO_IP, IP_RECVIF, &one, 4);
	setsockopt(s, IPPROTO_IP, IP_RECVTTL, &one, 4);
	setsockopt(s, IPPROTO_IP, IP_RECVPKTINFO, &one, 4);
	r = setsockopt(s, IPPROTO_IP, IP_MULTICAST_IFINDEX, &en0, 4);
	struct in_addr ifaddr = {0};
	socklen_t l = sizeof ifaddr;
	long g = getsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &ifaddr, &l);
	unsigned index = 0;
	socklen_t il = sizeof index;
	long gi = getsockopt(s, IPPROTO_IP, IP_MULTICAST_IFINDEX, &index, &il);
	printf("groups by en0's number: %s; IP_MULTICAST_IF says %s, %s, of %u bytes; IP_MULTICAST_IFINDEX says %s, en0's %d\n", said(r), said(g),
	       ifaddr.s_addr == mine.s_addr ? "en0's address" : ifaddr.s_addr ? "another address" : "none", l, said(gi), index == en0);
	struct ip_mreq mr = {{inet_addr("224.0.0.250")}, mine};
	r = setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr, sizeof mr);
	printf("224.0.0.250 joined on en0's address: %s", said(r));
	printf(", again: %s\n", said(setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr, sizeof mr)));
	struct group_req gr = {en0};
	struct sockaddr_in *ga = (void *)&gr.gr_group;
	ga->sin_len = sizeof *ga, ga->sin_family = AF_INET, ga->sin_addr.s_addr = inet_addr("224.0.0.252");
	printf("224.0.0.252 joined by en0's number: %s\n", said(setsockopt(s, IPPROTO_IP, MCAST_JOIN_GROUP, &gr, sizeof gr)));
	unsigned char ttl = 255;
	printf("a time to live of 255 for groups: %s\n", said(setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, 1)));
	struct sockaddr_in to = {sizeof to, AF_INET, htons(PORT), {inet_addr("224.0.0.250")}};
	printf("sent to 224.0.0.250: %s\n", said(sendto(s, "hello", 5, 0, (void *)&to, sizeof to)));
	back(s);
	to.sin_addr.s_addr = inet_addr("224.0.0.252");
	printf("sent to 224.0.0.252: %s\n", said(sendto(s, "hello!", 6, 0, (void *)&to, sizeof to)));
	back(s);
	to.sin_addr.s_addr = inet_addr("224.0.0.253");
	printf("sent to 224.0.0.253, which it is not in: %s\n", said(sendto(s, "hello!!", 7, 0, (void *)&to, sizeof to)));
	back(s);
	unsigned char no = 0;
	setsockopt(s, IPPROTO_IP, IP_MULTICAST_LOOP, &no, 1);
	to.sin_addr.s_addr = inet_addr("224.0.0.250");
	printf("told that it is not to come back, sent: %s\n", said(sendto(s, "hello", 5, 0, (void *)&to, sizeof to)));
	back(s);
	printf("224.0.0.250 left: %s", said(setsockopt(s, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mr, sizeof mr)));
	printf(", again: %s\n", said(setsockopt(s, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mr, sizeof mr)));
	close(s);

	// No interface joins on en0, the way to groups, and leaves where it was joined.
	int n = socket(AF_INET, SOCK_DGRAM, 0), lo = 1;
	setsockopt(n, SOL_SOCKET, SO_REUSEPORT, &one, 4);
	bind(n, (void *)&a, sizeof a);
	struct ip_mreq none = {{inet_addr("224.0.0.249")}, {0}}, by = {{inet_addr("224.0.0.249")}, mine};
	printf("224.0.0.249 joined on no interface: %s", said(setsockopt(n, IPPROTO_IP, IP_ADD_MEMBERSHIP, &none, sizeof none)));
	printf(", again on en0's address: %s", said(setsockopt(n, IPPROTO_IP, IP_ADD_MEMBERSHIP, &by, sizeof by)));
	printf(", left on en0's address: %s\n", said(setsockopt(n, IPPROTO_IP, IP_DROP_MEMBERSHIP, &by, sizeof by)));
	printf("joined on no interface again: %s", said(setsockopt(n, IPPROTO_IP, IP_ADD_MEMBERSHIP, &none, sizeof none)));
	printf(", left on no interface: %s", said(setsockopt(n, IPPROTO_IP, IP_DROP_MEMBERSHIP, &none, sizeof none)));
	printf(", again: %s\n", said(setsockopt(n, IPPROTO_IP, IP_DROP_MEMBERSHIP, &none, sizeof none)));
	printf("joined on no interface once more: %s\n", said(setsockopt(n, IPPROTO_IP, IP_ADD_MEMBERSHIP, &none, sizeof none)));
	// Sockets bound to an interface (IP_BOUND_IF) in the group on en0, the loopback's too.
	int bl = socket(AF_INET, SOCK_DGRAM, 0), be = socket(AF_INET, SOCK_DGRAM, 0);
	setsockopt(bl, SOL_SOCKET, SO_REUSEPORT, &one, 4);
	setsockopt(be, SOL_SOCKET, SO_REUSEPORT, &one, 4);
	printf("bound to the loopback: %s, to en0: %s\n", said(setsockopt(bl, IPPROTO_IP, IP_BOUND_IF, &lo, 4)), said(setsockopt(be, IPPROTO_IP, IP_BOUND_IF, &en0, 4)));
	bind(bl, (void *)&a, sizeof a);
	bind(be, (void *)&a, sizeof a);
	printf("they join on en0's address: %s, %s\n", said(setsockopt(bl, IPPROTO_IP, IP_ADD_MEMBERSHIP, &by, sizeof by)), said(setsockopt(be, IPPROTO_IP, IP_ADD_MEMBERSHIP, &by, sizeof by)));
	// A socket with no port sends by en0: it is given one.
	int u = socket(AF_INET, SOCK_DGRAM, 0);
	printf("one with no port, groups by en0's number: %s\n", said(setsockopt(u, IPPROTO_IP, IP_MULTICAST_IFINDEX, &en0, 4)));
	to.sin_addr.s_addr = inet_addr("224.0.0.249");
	printf("it sends to 224.0.0.249: %s\n", said(sendto(u, "hi", 2, 0, (void *)&to, sizeof to)));
	printf(" the one joined on no interface:\n");
	back(n);
	printf(" the one bound to the loopback:\n");
	back(bl);
	printf(" the one bound to en0:\n");
	back(be);
	printf(" the sender, not in the group:\n");
	back(u);
	close(n), close(bl), close(be), close(u);

	int t = socket(AF_INET6, SOCK_DGRAM, 0);
	setsockopt(t, SOL_SOCKET, SO_REUSEPORT, &one, 4);
	setsockopt(t, IPPROTO_IPV6, IPV6_V6ONLY, &one, 4);
	struct sockaddr_in6 b6 = {sizeof b6, AF_INET6, htons(PORT)};
	printf("a socket of the newer domain at every address: %s\n", said(bind(t, (void *)&b6, sizeof b6)));
	setsockopt(t, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, 4);
	setsockopt(t, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &one, 4);
	struct ipv6_mreq m6 = {{{{0}}}, en0};
	inet_pton(AF_INET6, "ff02::fb", &m6.ipv6mr_multiaddr);
	printf("ff02::fb joined on en0: %s\n", said(setsockopt(t, IPPROTO_IPV6, IPV6_JOIN_GROUP, &m6, sizeof m6)));
	int hops = 255;
	printf("255 hops for groups: %s\n", said(setsockopt(t, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, 4)));
	struct sockaddr_in6 t6 = {sizeof t6, AF_INET6, htons(PORT)};
	t6.sin6_addr = m6.ipv6mr_multiaddr, t6.sin6_scope_id = en0;
	printf("sent to ff02::fb of en0's scope: %s\n", said(sendto(t, "hello", 5, 0, (void *)&t6, sizeof t6)));
	back(t);
	printf("groups by en0 (IPV6_MULTICAST_IF): %s\n", said(setsockopt(t, IPPROTO_IPV6, IPV6_MULTICAST_IF, &en0, 4)));
	t6.sin6_scope_id = 0;
	printf("sent to ff02::fb of no scope: %s\n", said(sendto(t, "hello!", 6, 0, (void *)&t6, sizeof t6)));
	back(t);
	inet_pton(AF_INET6, "ff02::fc", &t6.sin6_addr);
	printf("sent to ff02::fc, which it is not in: %s\n", said(sendto(t, "hello!!", 7, 0, (void *)&t6, sizeof t6)));
	back(t);
	// One bound to the loopback (IPV6_BOUND_IF) in the group on en0, and one with no port that
	// sends to it by en0's scope.
	int t2 = socket(AF_INET6, SOCK_DGRAM, 0), lo6 = 1;
	setsockopt(t2, SOL_SOCKET, SO_REUSEPORT, &one, 4);
	setsockopt(t2, IPPROTO_IPV6, IPV6_V6ONLY, &one, 4);
	printf("one bound to the loopback: %s", said(setsockopt(t2, IPPROTO_IPV6, IPV6_BOUND_IF, &lo6, 4)));
	bind(t2, (void *)&b6, sizeof b6);
	printf(", joins ff02::fb on en0: %s\n", said(setsockopt(t2, IPPROTO_IPV6, IPV6_JOIN_GROUP, &m6, sizeof m6)));
	int u6 = socket(AF_INET6, SOCK_DGRAM, 0);
	inet_pton(AF_INET6, "ff02::fb", &t6.sin6_addr);
	t6.sin6_scope_id = en0;
	printf("one with no port sends to ff02::fb of en0's scope: %s\n", said(sendto(u6, "hi", 2, 0, (void *)&t6, sizeof t6)));
	printf(" the one at every address:\n");
	back(t);
	printf(" the one bound to the loopback:\n");
	back(t2);
	printf(" the sender, not in the group:\n");
	back(u6);
	close(t2), close(u6);
	printf("ff02::fb left: %s\n", said(setsockopt(t, IPPROTO_IPV6, IPV6_LEAVE_GROUP, &m6, sizeof m6)));
	close(t);
	return 0;
}
