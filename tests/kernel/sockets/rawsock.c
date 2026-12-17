// Raw Internet sockets, as traceroute, traceroute6, ping and ping6 use them, over the loopback;
// rawsockroot is the same program run as root. Without root: what a raw socket is refused with,
// and what ICMP and ICMPv6 datagram sockets are told of a UDP datagram sent to a port nobody has.
// As root: the raw sockets themselves. Prints no identification, port, flow label or time, which
// change from run to run.
#define __APPLE_USE_RFC_3542 1
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <unistd.h>

static uint16_t sum(const void *buf, size_t len, uint32_t s) {
	const uint8_t *b = buf;
	for (size_t i = 0; i + 1 < len; i += 2)
		s += (uint32_t)b[i] << 8 | b[i + 1];
	if (len & 1)
		s += (uint32_t)b[len - 1] << 8;
	while (s >> 16)
		s = (s & 0xffff) + (s >> 16);
	return ~s & 0xffff;
}

static const char *said(int r) {
	return r < 0 ? strerror(errno) : "ok";
}

static struct sockaddr_in to4(uint16_t port) {
	struct sockaddr_in a = {.sin_len = sizeof(a), .sin_family = AF_INET, .sin_port = htons(port)};
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	return a;
}

static struct sockaddr_in6 to6(uint16_t port) {
	struct sockaddr_in6 a = {.sin6_len = sizeof(a), .sin6_family = AF_INET6, .sin6_port = htons(port)};
	a.sin6_addr = in6addr_loopback;
	return a;
}

// A UDP port of the loopback that nobody has: one the kernel chose, let go.
static uint16_t freeport(int family) {
	int s = socket(family, SOCK_DGRAM, 0);
	struct sockaddr_storage a;
	socklen_t l = family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
	if (family == AF_INET) {
		struct sockaddr_in b = to4(0);
		memcpy(&a, &b, sizeof(b));
	} else {
		struct sockaddr_in6 b = to6(0);
		memcpy(&a, &b, sizeof(b));
	}
	bind(s, (struct sockaddr *)&a, l);
	getsockname(s, (struct sockaddr *)&a, &l);
	close(s);
	return ntohs(((struct sockaddr_in *)&a)->sin_port);
}

// One datagram, waited for at most two seconds; 0 when none came.
static ssize_t take(int s, void *buf, size_t len, struct msghdr *with) {
	struct pollfd p = {.fd = s, .events = POLLIN};
	if (poll(&p, 1, 2000) != 1)
		return 0;
	if (with) {
		struct iovec v = {buf, len};
		with->msg_iov = &v;
		with->msg_iovlen = 1;
		return recvmsg(s, with, 0);
	}
	return recv(s, buf, len, 0);
}

// What an IPv4 raw or ICMP socket reads of an ICMP error about a UDP datagram to port: the header
// as the kernel leaves it (ip_len in the host's order, less the header), the error, and the header
// and UDP header it quotes. Others' ICMP (a Mac's ICMP sockets see all of it) is passed over.
static ssize_t unreach4(int s, uint8_t *b, size_t len, uint16_t port) {
	for (int i = 0; i < 50; i++) {
		ssize_t n = take(s, b, len, NULL);
		if (n <= 0)
			return n;
		if (n >= 56 && b[9] == IPPROTO_ICMP && b[20] == ICMP_UNREACH && b[28 + 9] == IPPROTO_UDP &&
		    (b[50] << 8 | b[51]) == port)
			return n;
	}
	return 0;
}

static void show4(const char *who, const uint8_t *b, ssize_t n) {
	if (n <= 0) {
		printf("%s: nothing\n", who);
		return;
	}
	uint16_t len, off, qlen, qoff;
	memcpy(&len, b + 2, 2);
	memcpy(&off, b + 6, 2);
	memcpy(&qlen, b + 30, 2);
	memcpy(&qoff, b + 34, 2);
	printf("%s: %zd bytes, header %02x tos %d len %d off %#x ttl %d p %d sum %04x %s",
	       who, n, b[0], b[1], len, off, b[8], b[9], b[10] << 8 | b[11], inet_ntoa(*(struct in_addr *)(b + 12)));
	printf(" > %s\n", inet_ntoa(*(struct in_addr *)(b + 16)));
	printf("  icmp type %d code %d sum %s, next mtu %d\n", b[20], b[21], sum(b + 20, n - 20, 0) ? "bad" : "good",
	       b[26] << 8 | b[27]);
	printf("  quoted header %02x tos %d len %d off %#x ttl %d p %d sum %04x, udp len %d sum %04x, %zd bytes\n",
	       b[28], b[29], qlen, qoff, b[36], b[37], b[38] << 8 | b[39], b[52] << 8 | b[53], b[54] << 8 | b[55], n - 28);
}

static ssize_t unreach6(int s, uint8_t *b, size_t len, uint16_t port, struct msghdr *with) {
	for (int i = 0; i < 50; i++) {
		ssize_t n = take(s, b, len, with);
		if (n <= 0)
			return n;
		if (n >= 56 && b[0] == ICMP6_DST_UNREACH && b[8 + 6] == IPPROTO_UDP && (b[50] << 8 | b[51]) == port)
			return n;
	}
	return 0;
}

static void beside6(struct msghdr *m) {
	for (struct cmsghdr *c = CMSG_FIRSTHDR(m); c; c = CMSG_NXTHDR(m, c)) {
		if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO) {
			struct in6_pktinfo pi;
			char a[64];
			memcpy(&pi, CMSG_DATA(c), sizeof(pi));
			printf("  pktinfo %s if %u\n", inet_ntop(AF_INET6, &pi.ipi6_addr, a, sizeof(a)), pi.ipi6_ifindex);
		} else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_HOPLIMIT) {
			int h;
			memcpy(&h, CMSG_DATA(c), sizeof(h));
			printf("  hoplimit %d\n", h);
		} else {
			printf("  cmsg %d/%d\n", c->cmsg_level, c->cmsg_type);
		}
	}
}

static void show6(const char *who, const uint8_t *b, ssize_t n) {
	if (n <= 0) {
		printf("%s: nothing\n", who);
		return;
	}
	printf("%s: %zd bytes, icmp6 type %d code %d\n", who, n, b[0], b[1]);
	printf("  quoted version %d payload %d next %d hlim %d, udp len %d sum %04x, \"%s\"\n", b[8] >> 4,
	       b[12] << 8 | b[13], b[14], b[15], b[52] << 8 | b[53], b[54] << 8 | b[55], (const char *)b + 56);
}

static void creation(void) {
	int four[] = {0, 1, 6, 17, 50, 51, 253, 255};
	int six[] = {0, 6, 17, 43, 44, 50, 51, 58, 59, 60, 253};
	for (size_t i = 0; i < sizeof(four) / sizeof(*four); i++) {
		int s = socket(AF_INET, SOCK_RAW, four[i]);
		printf("raw inet %d: %s\n", four[i], said(s));
		close(s);
	}
	for (size_t i = 0; i < sizeof(six) / sizeof(*six); i++) {
		int s = socket(AF_INET6, SOCK_RAW, six[i]);
		printf("raw inet6 %d: %s\n", six[i], said(s));
		close(s);
	}
}

// A UDP datagram to a port nobody has, with a ttl of 7, comes back as port unreachable to every
// ICMP socket: two datagram sockets, and a raw one as root.
static void closed4(void) {
	int d1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP), d2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
	int r = getuid() == 0 ? socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) : -1;
	int u = socket(AF_INET, SOCK_DGRAM, 0), ttl = 7;
	uint16_t port = freeport(AF_INET);
	struct sockaddr_in a = to4(port);
	setsockopt(u, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
	printf("udp to a closed port: %s\n", said(sendto(u, "hello world", 12, 0, (struct sockaddr *)&a, sizeof(a))));
	uint8_t b1[512], b2[512], b3[512];
	ssize_t n1 = unreach4(d1, b1, sizeof(b1), port), n2 = unreach4(d2, b2, sizeof(b2), port);
	show4("icmp datagram socket", b1, n1);
	printf("another: %s\n", n2 == n1 && memcmp(b1, b2, n1) == 0 ? "the same" : "not the same");
	if (r >= 0) {
		ssize_t n3 = unreach4(r, b3, sizeof(b3), port);
		printf("raw icmp socket: %s\n", n3 == n1 && memcmp(b1, b3, n1) == 0 ? "the same" : "not the same");
	}
	close(d1), close(d2), close(r), close(u);
}

static void closed6(void) {
	int d = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6), u = socket(AF_INET6, SOCK_DGRAM, 0), on = 1, hops = 9;
	setsockopt(d, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on));
	setsockopt(d, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on));
	setsockopt(u, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops, sizeof(hops));
	uint16_t port = freeport(AF_INET6);
	struct sockaddr_in6 a = to6(port);
	printf("udp6 to a closed port: %s\n", said(sendto(u, "hello world", 12, 0, (struct sockaddr *)&a, sizeof(a))));
	uint8_t b[512] = {0}, beside[256];
	struct msghdr m = {.msg_control = beside, .msg_controllen = sizeof(beside)};
	ssize_t n = unreach6(d, b, sizeof(b) - 1, port, &m);
	show6("icmp6 datagram socket", b, n);
	if (n > 0)
		beside6(&m);
	close(d), close(u);
}

// How far a packet goes, as traceroute and traceroute6 ask it (by its numbers), and with more
// numbers after it.
static void sysctls(void) {
	int mibs[][5] = {{4, 2, 0, 3, 0}, {4, 30, 41, 3, 7}};
	const char *names[] = {"net.inet.ip.ttl", "net.inet6.ip6.hlim"};
	for (int i = 0; i < 2; i++) {
		int v = 0;
		size_t l = sizeof(v);
		int r = sysctl(mibs[i], 4, &v, &l, NULL, 0);
		printf("%s: %s %d", names[i], said(r), v);
		l = sizeof(v);
		printf(", with a number after it: %s\n", said(sysctl(mibs[i], 5, &v, &l, NULL, 0)));
	}
}

// ICMP6_FILTER of an ICMPv6 datagram socket: of no length (letting all through) or its own; and
// what an ICMP one says of it.
static void filters(void) {
	int s = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6), s4 = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
	struct icmp6_filter f;
	ICMP6_FILTER_SETBLOCKALL(&f);
	int lens[] = {0, 8, 32, 33};
	for (int i = 0; i < 4; i++)
		printf("icmp6 filter of %d bytes: %s\n", lens[i], said(setsockopt(s, IPPROTO_ICMPV6, ICMP6_FILTER, &f, lens[i])));
	int gets[] = {0, 8, 40};
	for (int i = 0; i < 3; i++) {
		char b[64];
		socklen_t l = gets[i];
		int r = getsockopt(s, IPPROTO_ICMPV6, ICMP6_FILTER, b, &l);
		printf("  asked with room for %d: %s, %u\n", gets[i], said(r), l);
	}
	socklen_t l = sizeof(f);
	printf("  of an icmp socket: %s, asked: %s\n", said(setsockopt(s4, IPPROTO_ICMPV6, ICMP6_FILTER, &f, sizeof(f))),
	       said(getsockopt(s4, IPPROTO_ICMPV6, ICMP6_FILTER, &f, &l)));
	close(s), close(s4);
}

static int intopt(int s, int level, int name) {
	int v = -99;
	socklen_t l = sizeof(v);
	return getsockopt(s, level, name, &v, &l) < 0 ? -errno * 1000 : v;
}

static void options(void) {
	int r = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP), on = 1;
	printf("raw icmp: type %d hdrincl %d ttl %d\n", intopt(r, SOL_SOCKET, SO_TYPE), intopt(r, IPPROTO_IP, IP_HDRINCL),
	       intopt(r, IPPROTO_IP, IP_TTL));
	setsockopt(r, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on));
	printf("  hdrincl set: %d\n", intopt(r, IPPROTO_IP, IP_HDRINCL));
	close(r);
	int i6 = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6), u6 = socket(AF_INET6, SOCK_RAW, IPPROTO_UDP);
	printf("raw icmp6: checksum %d hops %d; raw udp6: checksum %d\n", intopt(i6, IPPROTO_IPV6, IPV6_CHECKSUM),
	       intopt(i6, IPPROTO_IPV6, IPV6_UNICAST_HOPS), intopt(u6, IPPROTO_IPV6, IPV6_CHECKSUM));
	int vals[] = {2, 4, 3, -1, 6};
	for (size_t i = 0; i < sizeof(vals) / sizeof(*vals); i++) {
		int a = setsockopt(i6, IPPROTO_IPV6, IPV6_CHECKSUM, &vals[i], sizeof(int));
		const char *as = said(a);
		int b = setsockopt(u6, IPPROTO_IPV6, IPV6_CHECKSUM, &vals[i], sizeof(int));
		printf("  checksum %d: icmp6 %s, udp6 %s, then %d\n", vals[i], as, said(b), intopt(u6, IPPROTO_IPV6, IPV6_CHECKSUM));
	}
	int minus2 = -2;
	printf("  checksum -2: udp6 %s, then %d", said(setsockopt(u6, IPPROTO_IPV6, IPV6_CHECKSUM, &minus2, sizeof(int))),
	       intopt(u6, IPPROTO_IPV6, IPV6_CHECKSUM));
	struct sockaddr_in6 lo = to6(0);
	printf(", a send with it: %s\n", said(sendto(u6, "abcdefgh", 8, 0, (struct sockaddr *)&lo, sizeof(lo))));
	short two = 2;
	printf("  checksum of two bytes: %s\n", said(setsockopt(u6, IPPROTO_IPV6, IPV6_CHECKSUM, &two, sizeof(two))));
	struct icmp6_filter f;
	ICMP6_FILTER_SETBLOCKALL(&f);
	printf("  icmp6 filter: %s, of 8 bytes: %s, of a udp6 socket: %s\n",
	       said(setsockopt(i6, IPPROTO_ICMPV6, ICMP6_FILTER, &f, sizeof(f))), said(setsockopt(i6, IPPROTO_ICMPV6, ICMP6_FILTER, &f, 8)),
	       said(setsockopt(u6, IPPROTO_ICMPV6, ICMP6_FILTER, &f, sizeof(f))));
	close(i6), close(u6);
}

// traceroute's way: a header of its own (ip_len and ip_off in the host's order, no source) on an
// IPPROTO_RAW socket, and the answer on a raw ICMP one.
static void hdrincl(void) {
	int snd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW), r = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP), on = 1;
	printf("hdrincl: %s\n", said(setsockopt(snd, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on))));
	uint16_t port = freeport(AF_INET);
	struct sockaddr_in a = to4(port);
	uint8_t p[40] = {0x45, 0x10};
	uint16_t len = sizeof(p), id = 0x1234;
	memcpy(p + 2, &len, 2);
	memcpy(p + 4, &id, 2);
	p[8] = 5, p[9] = IPPROTO_UDP;
	memcpy(p + 16, &a.sin_addr, 4);
	p[20] = 0x9c, p[21] = 0x40, p[22] = port >> 8, p[23] = port;
	p[24] = 0, p[25] = 20;
	memcpy(p + 28, "traceroute!", 12);
	printf("  send: %zd\n", sendto(snd, p, sizeof(p), 0, (struct sockaddr *)&a, sizeof(a)));
	uint8_t b[512];
	ssize_t n = unreach4(r, b, sizeof(b), port);
	show4("  raw icmp socket", b, n);
	if (n > 0)
		printf("  quoted id %04x src %s\n", b[32] << 8 | b[33], inet_ntoa(*(struct in_addr *)(b + 40)));
	printf("  shorter than a header: %s\n", said(sendto(snd, p, 16, 0, (struct sockaddr *)&a, sizeof(a))));
	len = 60;
	memcpy(p + 2, &len, 2);
	printf("  ip_len past the end: %s\n", said(sendto(snd, p, sizeof(p), 0, (struct sockaddr *)&a, sizeof(a))));
	close(snd), close(r);
}

// A protocol of no one's but raw sockets': each of its own and each of protocol 0 has it, with
// the header the kernel made; an ICMP one does not.
static void ownproto4(void) {
	int snd = socket(AF_INET, SOCK_RAW, 253), mine = socket(AF_INET, SOCK_RAW, 253), all = socket(AF_INET, SOCK_RAW, 0);
	int ic = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP), tos = 0x20, ttl = 9;
	setsockopt(snd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
	setsockopt(snd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
	struct sockaddr_in a = to4(0);
	printf("protocol 253: %zd\n", sendto(snd, "abcdefgh", 8, 0, (struct sockaddr *)&a, sizeof(a)));
	int socks[] = {mine, all};
	for (int i = 0; i < 2; i++) {
		uint8_t b[256];
		ssize_t n = take(socks[i], b, sizeof(b), NULL);
		uint16_t len, off;
		memcpy(&len, b + 2, 2);
		memcpy(&off, b + 6, 2);
		if (n <= 0)
			printf("  %s: nothing\n", i ? "protocol 0" : "protocol 253");
		else
			printf("  %s: %zd bytes, header %02x tos %#x len %d off %#x ttl %d p %d sum %04x, \"%.8s\"\n",
			       i ? "protocol 0" : "protocol 253", n, b[0], b[1], len, off, b[8], b[9], b[10] << 8 | b[11],
			       (const char *)b + 20);
	}
	struct pollfd p = {.fd = ic, .events = POLLIN};
	printf("  icmp: %s\n", poll(&p, 1, 200) == 0 ? "nothing" : "something");
	connect(snd, (struct sockaddr *)&a, sizeof(a));
	printf("  connected, sendto: %s, send: %s\n", said(sendto(snd, "x", 1, 0, (struct sockaddr *)&a, sizeof(a))),
	       said(send(snd, "x", 1, 0)));
	close(snd), close(mine), close(all), close(ic);
}

// ping's way: an echo request on a raw ICMP socket is answered by the kernel with its own ttl.
// An echo request whose header says it came from another host is answered there, beyond a
// machine with no route but the loopback's: nothing comes back.
static void elsewhere(void) {
	int snd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW), r = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP), on = 1;
	setsockopt(snd, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on));
	uint8_t p[28] = {0x45, 0, 28, 0, 0, 0, 0, 0, 64, IPPROTO_ICMP, 0, 0, 192, 0, 2, 1, 127, 0, 0, 1, ICMP_ECHO, 0, 0, 0, 0x43, 0x43, 0, 1};
	uint16_t s = sum(p + 20, 8, 0);
	p[22] = s >> 8, p[23] = s;
	struct sockaddr_in a = to4(0);
	printf("echo from 192.0.2.1: %zd\n", sendto(snd, p, sizeof(p), 0, (struct sockaddr *)&a, sizeof(a)));
	struct pollfd w = {.fd = r, .events = POLLIN};
	int any = 0;
	while (poll(&w, 1, 500) == 1) {
		uint8_t b[256];
		ssize_t n = recv(r, b, sizeof(b), 0);
		any |= n >= 28 && b[20] == ICMP_ECHOREPLY && b[24] == 0x43;
	}
	printf("  reply: %s\n", any ? "came" : "none");
	close(snd), close(r);
}

static void echo4(void) {
	int r = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP), ttl = 3;
	setsockopt(r, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
	uint8_t e[16] = {ICMP_ECHO, 0, 0, 0, 0x42, 0x42, 0, 1, 'p', 'i', 'n', 'g'};
	uint16_t s = sum(e, sizeof(e), 0);
	e[2] = s >> 8, e[3] = s;
	struct sockaddr_in a = to4(0);
	printf("echo: %zd\n", sendto(r, e, sizeof(e), 0, (struct sockaddr *)&a, sizeof(a)));
	for (int i = 0; i < 50; i++) {
		uint8_t b[256];
		ssize_t n = take(r, b, sizeof(b), NULL);
		if (n <= 0) {
			printf("  nothing\n");
			break;
		}
		if (n == 36 && b[20] == ICMP_ECHOREPLY && b[24] == 0x42 && b[25] == 0x42) {
			uint16_t len;
			memcpy(&len, b + 2, 2);
			printf("  reply: %zd bytes, len %d ttl %d tos %d sum %s, \"%s\"\n", n, len, b[8], b[1],
			       sum(b + 20, n - 20, 0) ? "bad" : "good", (const char *)b + 28);
			break;
		}
	}
	close(r);
}

// ping6's and traceroute6's way: ICMPv6 checksums are the kernel's, and an echo request is handed
// to raw ICMPv6 sockets before it is answered. Another protocol's checksum is the kernel's where
// IPV6_CHECKSUM says.
static void six(void) {
	int r = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6), on = 1;
	setsockopt(r, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on));
	uint8_t e[12] = {ICMP6_ECHO_REQUEST, 0, 0, 0, 0x66, 0x66, 0, 1, 'p', 'n', 'g', 0};
	struct sockaddr_in6 a = to6(0);
	printf("echo6: %zd\n", sendto(r, e, sizeof(e), 0, (struct sockaddr *)&a, sizeof(a)));
	for (int i = 0; i < 2; i++) {
		uint8_t b[256], beside[128];
		struct msghdr m = {.msg_control = beside, .msg_controllen = sizeof(beside)};
		ssize_t n = take(r, b, sizeof(b), &m);
		if (n <= 0) {
			printf("  nothing\n");
			break;
		}
		printf("  %zd bytes, type %d code %d, \"%s\"\n", n, b[0], b[1], (const char *)b + 8);
		beside6(&m);
	}
	struct sockaddr_in6 mapped = {.sin6_len = sizeof(mapped), .sin6_family = AF_INET6};
	mapped.sin6_addr.s6_addr[10] = mapped.sin6_addr.s6_addr[11] = 0xff;
	mapped.sin6_addr.s6_addr[12] = 127, mapped.sin6_addr.s6_addr[15] = 1;
	printf("  to a mapped address: %s\n", said(sendto(r, e, sizeof(e), 0, (struct sockaddr *)&mapped, sizeof(mapped))));

	int snd = socket(AF_INET6, SOCK_RAW, 253), mine = socket(AF_INET6, SOCK_RAW, 253), two = 2;
	setsockopt(snd, IPPROTO_IPV6, IPV6_CHECKSUM, &two, sizeof(two));
	setsockopt(mine, IPPROTO_IPV6, IPV6_CHECKSUM, &two, sizeof(two));
	uint8_t p[8] = {'a', 'b', 0, 0, 'c', 'd', 'e', 'f'}, b[256];
	printf("protocol 253 over IPv6, checksum at 2: %zd\n", sendto(snd, p, sizeof(p), 0, (struct sockaddr *)&a, sizeof(a)));
	ssize_t n = take(mine, b, sizeof(b), NULL);
	if (n > 0) {
		uint8_t pseudo[40] = {0};
		memcpy(pseudo, &in6addr_loopback, 16);
		memcpy(pseudo + 16, &in6addr_loopback, 16);
		pseudo[35] = n, pseudo[39] = 253;
		uint16_t partial = ~sum(pseudo, sizeof(pseudo), 0);
		printf("  %zd bytes, \"%.2s..%.4s\", sum %s\n", n, b, b + 4, sum(b, n, partial) ? "bad" : "good");
	} else
		printf("  nothing\n");
	close(r), close(snd), close(mine);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	creation();
	sysctls();
	filters();
	closed4();
	closed6();
	if (getuid() != 0)
		return 0;
	options();
	hdrincl();
	ownproto4();
	echo4();
	elsewhere();
	six();
	return 0;
}
