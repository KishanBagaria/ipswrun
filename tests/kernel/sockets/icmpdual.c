// Dual-stack TCP/UDP binds, IPv4/IPv6 multicast socket options, and unprivileged ICMP/ICMPv6
// datagram sockets on loopback. Never prints ephemeral port numbers or timestamps; prints the
// same natively on macOS and under ipswrun.
#define __APPLE_USE_RFC_3542 1
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static uint16_t checksum(const void *buf, size_t len) {
	const uint8_t *b = (const uint8_t *)buf;
	uint32_t sum = 0;
	for (size_t i = 0; i + 1 < len; i += 2)
		sum += ((uint32_t)b[i] << 8) | b[i + 1];
	if (len & 1)
		sum += (uint32_t)b[len - 1] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)(~sum & 0xffff);
}

static const char *errstr(int rc) {
	return rc == 0 ? "ok" : strerror(errno);
}

static void bind_tcp_pair(int v6first, int v6any, int v6only, int v4any, int r1, int r2) {
	int s1 = socket(v6first ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
	int s2 = socket(v6first ? AF_INET : AF_INET6, SOCK_STREAM, 0);
	int on = 1, off = 0;
	if (v6first)
		setsockopt(s1, IPPROTO_IPV6, IPV6_V6ONLY, v6only ? &on : &off, sizeof(on));
	else
		setsockopt(s2, IPPROTO_IPV6, IPV6_V6ONLY, v6only ? &on : &off, sizeof(on));
	if (r1) setsockopt(s1, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
	if (r2) setsockopt(s2, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

	uint16_t port = 0;
	if (v6first) {
		struct sockaddr_in6 a6 = {0};
		a6.sin6_len = sizeof(a6);
		a6.sin6_family = AF_INET6;
		a6.sin6_addr = v6any ? in6addr_any : in6addr_loopback;
		bind(s1, (struct sockaddr *)&a6, sizeof(a6));
		socklen_t l = sizeof(a6);
		getsockname(s1, (struct sockaddr *)&a6, &l);
		port = a6.sin6_port;

		struct sockaddr_in a4 = {0};
		a4.sin_len = sizeof(a4);
		a4.sin_family = AF_INET;
		a4.sin_addr.s_addr = htonl(v4any ? INADDR_ANY : INADDR_LOOPBACK);
		a4.sin_port = port;
		errno = 0;
		int rc = bind(s2, (struct sockaddr *)&a4, sizeof(a4));
		printf("tcp v6(%s,only=%d,r=%d)->v4(%s,r=%d): %s\n",
		       v6any ? "::" : "::1", v6only, r1, v4any ? "0" : "127", r2, errstr(rc));
	} else {
		struct sockaddr_in a4 = {0};
		a4.sin_len = sizeof(a4);
		a4.sin_family = AF_INET;
		a4.sin_addr.s_addr = htonl(v4any ? INADDR_ANY : INADDR_LOOPBACK);
		bind(s1, (struct sockaddr *)&a4, sizeof(a4));
		socklen_t l = sizeof(a4);
		getsockname(s1, (struct sockaddr *)&a4, &l);
		port = a4.sin_port;

		struct sockaddr_in6 a6 = {0};
		a6.sin6_len = sizeof(a6);
		a6.sin6_family = AF_INET6;
		a6.sin6_addr = v6any ? in6addr_any : in6addr_loopback;
		a6.sin6_port = port;
		errno = 0;
		int rc = bind(s2, (struct sockaddr *)&a6, sizeof(a6));
		printf("tcp v4(%s,r=%d)->v6(%s,only=%d,r=%d): %s\n",
		       v4any ? "0" : "127", r1, v6any ? "::" : "::1", v6only, r2, errstr(rc));
	}
	close(s2);
	close(s1);
}

static void test_dual_tcp(void) {
	// v6(::, dual) -> v4(127.0.0.1) requires SO_REUSEADDR on the new socket
	bind_tcp_pair(1, 1, 0, 0, 0, 0);
	bind_tcp_pair(1, 1, 0, 0, 1, 0);
	bind_tcp_pair(1, 1, 0, 0, 0, 1);
	bind_tcp_pair(1, 1, 0, 0, 1, 1);
	// v6(::, dual) -> v4(0.0.0.0) always conflicts even with SO_REUSEADDR
	bind_tcp_pair(1, 1, 0, 1, 1, 1);
	// v6(::, only=1) separates from v4(0.0.0.0)
	bind_tcp_pair(1, 1, 1, 1, 0, 0);
	// v4(127.0.0.1) -> v6(::, dual) requires SO_REUSEADDR on the new socket
	bind_tcp_pair(0, 1, 0, 0, 0, 0);
	bind_tcp_pair(0, 1, 0, 0, 1, 0);
	bind_tcp_pair(0, 1, 0, 0, 0, 1);
	bind_tcp_pair(0, 1, 0, 0, 1, 1);
	// v4(0.0.0.0) -> v6(::, only=1) succeeds
	bind_tcp_pair(0, 1, 1, 1, 0, 0);
}

static void test_dual_udp_and_mcast(void) {
	int on = 1, off = 0;
	// UDP dual-stack v6(::, only=0) + v4(0.0.0.0) conflicts without reuseport, succeeds with only=1
	for (int only = 0; only <= 1; only++) {
		int u6 = socket(AF_INET6, SOCK_DGRAM, 0);
		int u4 = socket(AF_INET, SOCK_DGRAM, 0);
		setsockopt(u6, IPPROTO_IPV6, IPV6_V6ONLY, only ? &on : &off, sizeof(on));
		struct sockaddr_in6 a6 = {0};
		a6.sin6_len = sizeof(a6);
		a6.sin6_family = AF_INET6;
		a6.sin6_addr = in6addr_any;
		bind(u6, (struct sockaddr *)&a6, sizeof(a6));
		socklen_t l = sizeof(a6);
		getsockname(u6, (struct sockaddr *)&a6, &l);

		struct sockaddr_in a4 = {0};
		a4.sin_len = sizeof(a4);
		a4.sin_family = AF_INET;
		a4.sin_addr.s_addr = htonl(INADDR_ANY);
		a4.sin_port = a6.sin6_port;
		errno = 0;
		int rc = bind(u4, (struct sockaddr *)&a4, sizeof(a4));
		printf("udp v6(::,only=%d)->v4(0): %s\n", only, errstr(rc));
		close(u4);
		close(u6);
	}

	// Multicast TTL/LOOP getsockopt optlen 0..5 + IP_MULTICAST_IF + IP_ADD/DROP_MEMBERSHIP
	int u4 = socket(AF_INET, SOCK_DGRAM, 0);
	unsigned char ttl = 5, loop = 0;
	setsockopt(u4, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, 1);
	setsockopt(u4, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, 1);
	for (socklen_t req = 0; req <= 5; req++) {
		uint8_t b[8];
		memset(b, 0xaa, sizeof(b));
		socklen_t len = req;
		errno = 0;
		int rc = getsockopt(u4, IPPROTO_IP, IP_MULTICAST_TTL, b, &len);
		printf("mcast ttl req=%u: %s outlen=%u b0=%02x b1=%02x\n", req, errstr(rc), len, b[0], b[1]);
	}
	struct in_addr lo = { .s_addr = htonl(INADDR_LOOPBACK) };
	struct in_addr bad = { .s_addr = htonl(0x01020304) };
	errno = 0; printf("mcast4 if lo: %s\n", errstr(setsockopt(u4, IPPROTO_IP, IP_MULTICAST_IF, &lo, sizeof(lo))));
	errno = 0; printf("mcast4 if bad: %s\n", errstr(setsockopt(u4, IPPROTO_IP, IP_MULTICAST_IF, &bad, sizeof(bad))));

	struct ip_mreq mreq;
	inet_pton(AF_INET, "224.0.0.251", &mreq.imr_multiaddr);
	mreq.imr_interface = lo;
	errno = 0; printf("mcast4 add: %s\n", errstr(setsockopt(u4, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq))));
	errno = 0; printf("mcast4 add dup: %s\n", errstr(setsockopt(u4, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq))));
	errno = 0; printf("mcast4 drop: %s\n", errstr(setsockopt(u4, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mreq, sizeof(mreq))));
	errno = 0; printf("mcast4 drop again: %s\n", errstr(setsockopt(u4, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mreq, sizeof(mreq))));
	close(u4);

	int u6 = socket(AF_INET6, SOCK_DGRAM, 0);
	int hops = 255, minmtu = 1;
	errno = 0; printf("mcast6 hops: %s\n", errstr(setsockopt(u6, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops))));
	errno = 0; printf("mcast6 minmtu: %s\n", errstr(setsockopt(u6, IPPROTO_IPV6, IPV6_USE_MIN_MTU, &minmtu, sizeof(minmtu))));
	struct ipv6_mreq m6 = {0};
	inet_pton(AF_INET6, "ff02::fb", &m6.ipv6mr_multiaddr);
	m6.ipv6mr_interface = 1; // lo0
	errno = 0; printf("mcast6 join lo0: %s\n", errstr(setsockopt(u6, IPPROTO_IPV6, IPV6_JOIN_GROUP, &m6, sizeof(m6))));
	errno = 0; printf("mcast6 join dup: %s\n", errstr(setsockopt(u6, IPPROTO_IPV6, IPV6_JOIN_GROUP, &m6, sizeof(m6))));
	errno = 0; printf("mcast6 leave: %s\n", errstr(setsockopt(u6, IPPROTO_IPV6, IPV6_LEAVE_GROUP, &m6, sizeof(m6))));
	errno = 0; printf("mcast6 leave again: %s\n", errstr(setsockopt(u6, IPPROTO_IPV6, IPV6_LEAVE_GROUP, &m6, sizeof(m6))));
	close(u6);
}

static void test_icmp(int do_echo) {
	errno = 0;
	int raw = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	printf("icmp4 raw: %s\n", errstr(raw >= 0 ? 0 : -1));
	if (raw >= 0) close(raw);

	int s4 = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
	int ttl = 42, on = 1, got_v = 0;
	socklen_t gl = sizeof(got_v);
	errno = 0; printf("icmp4 set ttl: %s\n", errstr(setsockopt(s4, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl))));
	getsockopt(s4, IPPROTO_IP, IP_TTL, &got_v, &gl);
	printf("icmp4 get ttl: %d\n", got_v);
	errno = 0; printf("icmp4 set recvttl: %s\n", errstr(setsockopt(s4, IPPROTO_IP, IP_RECVTTL, &on, sizeof(on))));
	errno = 0; printf("icmp4 set recvtos: %s\n", errstr(setsockopt(s4, IPPROTO_IP, IP_RECVTOS, &on, sizeof(on))));

	struct sockaddr_in dst4 = {0};
	dst4.sin_len = sizeof(dst4);
	dst4.sin_family = AF_INET;
	dst4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	// Invalid type, short packet, and nonblocking recv on empty queue
	uint8_t bad4[8] = {3, 0, 0, 0, 0, 0, 0, 1};
	errno = 0; printf("icmp4 bad type: %s\n", errstr(sendto(s4, bad4, sizeof(bad4), 0, (struct sockaddr *)&dst4, sizeof(dst4)) >= 0 ? 0 : -1));
	errno = 0; printf("icmp4 short: %s\n", errstr(sendto(s4, bad4, 4, 0, (struct sockaddr *)&dst4, sizeof(dst4)) >= 0 ? 0 : -1));
	uint8_t rbuf[128] = {0};
	uint8_t cbuf[128] = {0};
	errno = 0; printf("icmp4 empty recv: %s\n", errstr(recv(s4, rbuf, sizeof(rbuf), MSG_DONTWAIT) >= 0 ? 0 : -1));

	// Echo request to 127.0.0.1
	uint8_t req4[16] = {8, 0, 0, 0, 0x12, 0x34, 0x00, 0x07, 'i', 'p', 's', 'w', 'r', 'u', 'n', '!'};
	uint16_t cs = checksum(req4, sizeof(req4));
	req4[2] = cs >> 8; req4[3] = cs & 0xff;
	ssize_t sent = sendto(s4, req4, sizeof(req4), 0, (struct sockaddr *)&dst4, sizeof(dst4));
	printf("icmp4 sendto: %zd\n", sent);

	if (do_echo) {
		struct sockaddr_in from4 = {0};
		struct iovec iov = { .iov_base = rbuf, .iov_len = sizeof(rbuf) };
		struct msghdr mh = {
			.msg_name = &from4, .msg_namelen = sizeof(from4),
			.msg_iov = &iov, .msg_iovlen = 1,
			.msg_control = cbuf, .msg_controllen = sizeof(cbuf),
		};
		ssize_t got = recvmsg(s4, &mh, 0);
		int got_ttl = -1;
		for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
			if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_RECVTTL)
				got_ttl = *(unsigned char *)CMSG_DATA(cm);
		}
		int iphdr_len = (rbuf[0] & 0x0f) * 4;
		const uint8_t *ic = rbuf + iphdr_len;
		uint16_t rseq = ((uint16_t)ic[6] << 8) | ic[7];
		int payload_ok = got == iphdr_len + (ssize_t)sizeof(req4) && memcmp(ic + 8, req4 + 8, 8) == 0;
		int csum_ok = checksum(ic, (size_t)(got - iphdr_len)) == 0;
		printf("icmp4 echo: sent=%zd got=%zd type=%u code=%u seq=%u ttl=%u cmsg_ttl=%d payload=%d csum=%d\n",
		       sent, got, ic[0], ic[1], rseq, rbuf[8], got_ttl, payload_ok, csum_ok);
	}
	close(s4);

	// ICMPv6
	int s6 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
	int hops = 55;
	errno = 0; printf("icmp6 set hops: %s\n", errstr(setsockopt(s6, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops, sizeof(hops))));
	gl = sizeof(got_v);
	getsockopt(s6, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &got_v, &gl);
	printf("icmp6 get hops: %d\n", got_v);
	errno = 0; printf("icmp6 set recvhoplimit: %s\n", errstr(setsockopt(s6, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on))));
	int minmtu = 1;
	errno = 0; printf("icmp6 set minmtu: %s\n", errstr(setsockopt(s6, IPPROTO_IPV6, IPV6_USE_MIN_MTU, &minmtu, sizeof(minmtu))));
	errno = 0; printf("icmp6 set checksum: %s\n", errstr(setsockopt(s6, IPPROTO_IPV6, IPV6_CHECKSUM, &on, sizeof(on))));

	struct sockaddr_in6 dst6 = {0};
	dst6.sin6_len = sizeof(dst6);
	dst6.sin6_family = AF_INET6;
	dst6.sin6_addr = in6addr_loopback;

	uint8_t bad6[8] = {135, 0, 0, 0, 0, 0, 0, 1};
	errno = 0; printf("icmp6 bad type: %s\n", errstr(sendto(s6, bad6, sizeof(bad6), 0, (struct sockaddr *)&dst6, sizeof(dst6)) >= 0 ? 0 : -1));
	errno = 0; printf("icmp6 short: %s\n", errstr(sendto(s6, bad6, 4, 0, (struct sockaddr *)&dst6, sizeof(dst6)) >= 0 ? 0 : -1));

	uint8_t req6[16] = {128, 0, 0, 0, 0x00, 0x00, 0x00, 0x09, 'v', '6', 'e', 'c', 'h', 'o', 'o', 'k'};
	if (do_echo) {
		sent = sendto(s6, req6, sizeof(req6), 0, (struct sockaddr *)&dst6, sizeof(dst6));
		memset(rbuf, 0, sizeof(rbuf));
		memset(cbuf, 0, sizeof(cbuf));
		struct sockaddr_in6 from6 = {0};
		struct iovec iov = { .iov_base = rbuf, .iov_len = sizeof(rbuf) };
		struct msghdr mh = {
			.msg_name = &from6, .msg_namelen = sizeof(from6),
			.msg_iov = &iov, .msg_iovlen = 1,
			.msg_control = cbuf, .msg_controllen = sizeof(cbuf),
		};
		ssize_t got = recvmsg(s6, &mh, 0);
		int got_hops = -1;
		for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
			if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_HOPLIMIT)
				got_hops = *(int *)CMSG_DATA(cm);
		}
		uint16_t seq6 = ((uint16_t)rbuf[6] << 8) | rbuf[7];
		printf("icmp6 echo: sent=%zd got=%zd type=%u code=%u seq=%u hops=%d payload=%d\n",
		       sent, got, rbuf[0], rbuf[1], seq6, got_hops,
		       got == (ssize_t)sizeof(req6) && memcmp(rbuf + 8, req6 + 8, 8) == 0);
	}

	// ICMP6_FILTER round-trip and blocking echo reply (129)
	struct icmp6_filter filt, got_filt;
	ICMP6_FILTER_SETBLOCKALL(&filt);
	errno = 0; printf("icmp6 set filter: %s\n", errstr(setsockopt(s6, IPPROTO_ICMPV6, ICMP6_FILTER, &filt, sizeof(filt))));
	socklen_t fl = sizeof(got_filt);
	memset(&got_filt, 0, sizeof(got_filt));
	errno = 0; printf("icmp6 get filter: %s eq=%d\n",
	       errstr(getsockopt(s6, IPPROTO_ICMPV6, ICMP6_FILTER, &got_filt, &fl)),
	       fl == sizeof(filt) && memcmp(&filt, &got_filt, sizeof(filt)) == 0);
	sent = sendto(s6, req6, sizeof(req6), 0, (struct sockaddr *)&dst6, sizeof(dst6));
	printf("icmp6 filtered sendto: %zd\n", sent);
	errno = 0;
	ssize_t dropped = recv(s6, rbuf, sizeof(rbuf), MSG_DONTWAIT);
	printf("icmp6 filtered recv: %s\n", errstr(dropped >= 0 ? 0 : -1));
	close(s6);
}

int main(int argc, char **argv) {
	int do_echo = argc > 1 && strcmp(argv[1], "echo") == 0;
	test_dual_tcp();
	test_dual_udp_and_mcast();
	test_icmp(do_echo);
	return 0;
}
