// Groups of many on the loopback: joining and leaving one (MCAST_JOIN_GROUP, MCAST_LEAVE_GROUP
// and the older ways), the interface a socket sends to one by, and who gets what is sent to one
// (as measured on macOS 27.2.1).
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <stdlib.h>
#include <poll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
static unsigned lo;
static int opt(const char *what, int s, int level, int name, const void *v, socklen_t n) {
	errno = 0; int r = setsockopt(s, level, name, v, n);
	printf("  %s: %d errno %d\n", what, r, r ? errno : 0); return r;
}
static struct group_req group4(const char *ip, unsigned ifi) {
	struct group_req g; memset(&g, 0, sizeof g); g.gr_interface = ifi;
	struct sockaddr_in *a = (void *)&g.gr_group; a->sin_len = sizeof *a; a->sin_family = AF_INET; inet_pton(AF_INET, ip, &a->sin_addr);
	return g;
}
static struct group_req group6(const char *ip, unsigned ifi) {
	struct group_req g; memset(&g, 0, sizeof g); g.gr_interface = ifi;
	struct sockaddr_in6 *a = (void *)&g.gr_group; a->sin6_len = sizeof *a; a->sin6_family = AF_INET6; inet_pton(AF_INET6, ip, &a->sin6_addr);
	return g;
}
static int sock4(int port) {
	int s = socket(AF_INET, SOCK_DGRAM, 0), one = 1;
	setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, 4);
	if (port) { struct sockaddr_in a = {sizeof a, AF_INET, htons(port)}; if (bind(s, (void *)&a, sizeof a)) printf("  bind errno %d\n", errno); }
	return s;
}
static int sock6(int port) {
	int s = socket(AF_INET6, SOCK_DGRAM, 0), one = 1;
	setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, 4);
	setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &one, 4);
	if (port) { struct sockaddr_in6 a = {sizeof a, AF_INET6, htons(port)}; if (bind(s, (void *)&a, sizeof a)) printf("  bind errno %d\n", errno); }
	return s;
}
static int port_of(int s) { struct sockaddr_storage a; socklen_t n = sizeof a; getsockname(s, (void *)&a, &n); return ntohs(((struct sockaddr_in *)&a)->sin_port); }
static void got(const char *who, int s, int sender) {
	struct pollfd f = {s, POLLIN}; int n = 0; char from[80] = "";
	while (poll(&f, 1, 150) > 0) {
		char b[64]; struct sockaddr_storage a; socklen_t al = sizeof a;
		ssize_t r = recvfrom(s, b, sizeof b, 0, (void *)&a, &al); if (r < 0) break; n++;
		char ip[64] = "?"; int port = 0;
		if (a.ss_family == AF_INET) { inet_ntop(AF_INET, &((struct sockaddr_in *)&a)->sin_addr, ip, sizeof ip); port = ntohs(((struct sockaddr_in *)&a)->sin_port); }
		else { struct sockaddr_in6 *x = (void *)&a; inet_ntop(AF_INET6, &x->sin6_addr, ip, sizeof ip); port = ntohs(x->sin6_port); if (x->sin6_scope_id) strlcat(ip, x->sin6_scope_id == lo ? "%lo0" : "%other", sizeof ip); }
		snprintf(from, sizeof from, " from %s, %s, %d bytes of address", ip, port == sender ? "the sender's port" : "another port", al);
	}
	printf("  %s got %d%s\n", who, n, from);
}
static void send4(const char *what, int s, const char *ip, int port) {
	struct sockaddr_in a = {sizeof a, AF_INET, htons(port)}; inet_pton(AF_INET, ip, &a.sin_addr);
	errno = 0; ssize_t r = sendto(s, "hello", 5, 0, (void *)&a, sizeof a);
	printf("%s: %zd errno %d\n", what, r, r < 0 ? errno : 0);
}
static void send6(const char *what, int s, const char *ip, int port, unsigned scope) {
	struct sockaddr_in6 a = {sizeof a, AF_INET6, htons(port)}; inet_pton(AF_INET6, ip, &a.sin6_addr); a.sin6_scope_id = scope;
	errno = 0; ssize_t r = sendto(s, "hello", 5, 0, (void *)&a, sizeof a);
	printf("%s: %zd errno %d\n", what, r, r < 0 ? errno : 0);
}
static void getint(const char *what, int s, int level, int name) {
	unsigned v = 0xeeeeeeee; socklen_t n = 4; errno = 0; int r = getsockopt(s, level, name, &v, &n);
	if (r) printf("  %s: errno %d\n", what, errno); else if (name == IP_MULTICAST_IF && level == IPPROTO_IP) { char ip[32]; inet_ntop(AF_INET, &v, ip, sizeof ip); printf("  %s: %s (%u bytes)\n", what, ip, n); }
	else printf("  %s: %s (%u bytes)\n", what, v == lo ? "lo0's" : v == 0 ? "0" : v == 1 ? "1" : "another", n);
}
int main(void) {
	lo = if_nametoindex("lo0"); printf("lo0 is interface %s\n", lo == 1 ? "1" : "not 1");
	struct ip_mreq m; struct ipv6_mreq m6; struct group_req g;
	printf("the older domain: groups\n");
	int r1 = sock4(0); struct sockaddr_in any = {sizeof any, AF_INET}; bind(r1, (void *)&any, sizeof any); int P = port_of(r1);
	g = group4("224.0.0.251", lo);
	opt("leave, not joined", r1, IPPROTO_IP, MCAST_LEAVE_GROUP, &g, sizeof g);
	opt("join", r1, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g);
	opt("join again", r1, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g);
	inet_pton(AF_INET, "224.0.0.251", &m.imr_multiaddr); inet_pton(AF_INET, "127.0.0.1", &m.imr_interface);
	opt("join the older way, at 127.0.0.1", r1, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m);
	opt("leave the older way", r1, IPPROTO_IP, IP_DROP_MEMBERSHIP, &m, sizeof m);
	opt("leave, left the older way", r1, IPPROTO_IP, MCAST_LEAVE_GROUP, &g, sizeof g);
	opt("join the older way", r1, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m);
	opt("leave, joined the older way", r1, IPPROTO_IP, MCAST_LEAVE_GROUP, &g, sizeof g);
	opt("join, 131 bytes", r1, IPPROTO_IP, MCAST_JOIN_GROUP, &g, 131);
	char big[140]; memset(big, 0, sizeof big); memcpy(big, &g, sizeof g);
	opt("join, 133 bytes", r1, IPPROTO_IP, MCAST_JOIN_GROUP, big, 133);
	opt("leave", r1, IPPROTO_IP, MCAST_LEAVE_GROUP, &g, sizeof g);
	opt("join, nowhere", r1, IPPROTO_IP, MCAST_JOIN_GROUP, NULL, sizeof g);
	g = group4("224.0.0.251", 99999); opt("join, an interface there is not", r1, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g);
	g = group4("127.0.0.1", lo); opt("join, an address of one", r1, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g);
	g = group4("239.1.2.3", lo); opt("join another group", r1, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g);
	opt("leave it", r1, IPPROTO_IP, MCAST_LEAVE_GROUP, &g, sizeof g);
	g = group6("ff02::fb", lo); opt("join a group of the newer domain", r1, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g);
	g = group4("224.0.0.251", lo); ((struct sockaddr *)&g.gr_group)->sa_len = 0; opt("join, the address of no length", r1, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g);
	g = group4("224.0.0.251", lo); opt("join at the newer domain's level", r1, IPPROTO_IPV6, MCAST_JOIN_GROUP, &g, sizeof g);

	printf("the older domain: which interface\n");
	int s = sock4(0);
	getint("IP_MULTICAST_IFINDEX at first", s, IPPROTO_IP, IP_MULTICAST_IFINDEX);
	getint("IP_MULTICAST_IF at first", s, IPPROTO_IP, IP_MULTICAST_IF);
	unsigned v = lo; opt("IP_MULTICAST_IFINDEX lo0's", s, IPPROTO_IP, IP_MULTICAST_IFINDEX, &v, 4);
	getint("then", s, IPPROTO_IP, IP_MULTICAST_IFINDEX);
	getint("IP_MULTICAST_IF then", s, IPPROTO_IP, IP_MULTICAST_IF);
	v = 99999; opt("IP_MULTICAST_IFINDEX of none", s, IPPROTO_IP, IP_MULTICAST_IFINDEX, &v, 4);
	getint("then", s, IPPROTO_IP, IP_MULTICAST_IFINDEX);
	v = lo; opt("of 3 bytes", s, IPPROTO_IP, IP_MULTICAST_IFINDEX, &v, 3); opt("of 8 bytes", s, IPPROTO_IP, IP_MULTICAST_IFINDEX, big, 8);
	v = 0; opt("IP_MULTICAST_IFINDEX 0", s, IPPROTO_IP, IP_MULTICAST_IFINDEX, &v, 4);
	getint("then", s, IPPROTO_IP, IP_MULTICAST_IFINDEX);
	struct in_addr l4; inet_pton(AF_INET, "127.0.0.1", &l4); opt("IP_MULTICAST_IF 127.0.0.1", s, IPPROTO_IP, IP_MULTICAST_IF, &l4, 4);
	getint("IP_MULTICAST_IFINDEX then", s, IPPROTO_IP, IP_MULTICAST_IFINDEX);
	int s6 = sock6(0);
	v = lo; opt("of a socket of the newer domain", s6, IPPROTO_IP, IP_MULTICAST_IFINDEX, &v, 4);
	close(s6);

	printf("the older domain: who gets what is sent to a group\n");
	g = group4("224.0.0.251", lo); opt("one joins", r1, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g);
	int r2 = sock4(P);
	int r3 = sock4(0); bind(r3, (void *)&any, sizeof any); opt("one at another port joins", r3, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g);
	int r4 = sock4(P); opt("one joins the older way", r4, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m);
	int r5 = sock4(P); g = group4("239.1.2.3", lo); opt("one joins another group", r5, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g);
	bind(s, (void *)&any, sizeof any); int SP = port_of(s);
	send4("sent to the group by the loopback", s, "224.0.0.251", P);
	got("who joined", r1, SP); got("who did not", r2, SP); got("who joined at another port", r3, SP); got("who joined the older way", r4, SP); got("who joined another group", r5, SP); got("the sender", s, SP);
	send4("sent to the other group", s, "239.1.2.3", P);
	got("who joined", r1, SP); got("who did not", r2, SP); got("who joined another group", r5, SP);
	v = 0; unsigned char c0 = 0; opt("not to come back (IP_MULTICAST_LOOP 0)", s, IPPROTO_IP, IP_MULTICAST_LOOP, &c0, 1);
	send4("sent to the group", s, "224.0.0.251", P);
	got("who joined", r1, SP); got("who joined the older way", r4, SP);
	l4.s_addr = 0; v = lo;
	opt("the one who joined sends by the loopback", r1, IPPROTO_IP, IP_MULTICAST_IFINDEX, &v, 4);
	send4("sent to the group by one who joined", r1, "224.0.0.251", P);
	got("itself", r1, P); got("who joined the older way", r4, P); got("who did not", r2, P);
	opt("the one who joined leaves", r1, IPPROTO_IP, MCAST_LEAVE_GROUP, (g = group4("224.0.0.251", lo), &g), sizeof g);
	unsigned char c1 = 1; setsockopt(s, IPPROTO_IP, IP_MULTICAST_LOOP, &c1, 1);
	send4("sent to the group", s, "224.0.0.251", P);
	got("who left", r1, SP); got("who joined the older way", r4, SP);
	close(r4);
	send4("sent to the group, the last who joined at the port closed", s, "224.0.0.251", P);
	got("who left", r1, SP); got("who did not", r2, SP);
	close(r1); close(r2); close(r3); close(r5); close(s);

	printf("the newer domain: groups\n");
	r1 = sock6(0); struct sockaddr_in6 any6 = {sizeof any6, AF_INET6}; bind(r1, (void *)&any6, sizeof any6); P = port_of(r1);
	g = group6("ff02::fb", lo);
	opt("leave, not joined", r1, IPPROTO_IPV6, MCAST_LEAVE_GROUP, &g, sizeof g);
	opt("join", r1, IPPROTO_IPV6, MCAST_JOIN_GROUP, &g, sizeof g);
	opt("join again", r1, IPPROTO_IPV6, MCAST_JOIN_GROUP, &g, sizeof g);
	inet_pton(AF_INET6, "ff02::fb", &m6.ipv6mr_multiaddr); m6.ipv6mr_interface = lo;
	opt("join the older way", r1, IPPROTO_IPV6, IPV6_JOIN_GROUP, &m6, sizeof m6);
	opt("leave the older way", r1, IPPROTO_IPV6, IPV6_LEAVE_GROUP, &m6, sizeof m6);
	opt("leave, left the older way", r1, IPPROTO_IPV6, MCAST_LEAVE_GROUP, &g, sizeof g);
	opt("join, 131 bytes", r1, IPPROTO_IPV6, MCAST_JOIN_GROUP, &g, 131);
	g = group6("ff02::fb", 99999); opt("join, an interface there is not", r1, IPPROTO_IPV6, MCAST_JOIN_GROUP, &g, sizeof g);
	g = group6("::1", lo); opt("join, an address of one", r1, IPPROTO_IPV6, MCAST_JOIN_GROUP, &g, sizeof g);
	g = group4("224.0.0.251", lo); opt("join a group of the older domain", r1, IPPROTO_IPV6, MCAST_JOIN_GROUP, &g, sizeof g);
	g = group6("ff02::fb", lo); opt("join at the older domain's level", r1, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g);

	printf("the newer domain: who gets what is sent to a group\n");
	opt("one joins", r1, IPPROTO_IPV6, MCAST_JOIN_GROUP, &g, sizeof g);
	r2 = sock6(P);
	r4 = sock6(P); opt("one joins the older way", r4, IPPROTO_IPV6, IPV6_JOIN_GROUP, &m6, sizeof m6);
	s = sock6(0); bind(s, (void *)&any6, sizeof any6); SP = port_of(s);
	send6("sent to the group with the loopback's scope", s, "ff02::fb", P, lo);
	got("who joined", r1, SP); got("who did not", r2, SP); got("who joined the older way", r4, SP); got("the sender", s, SP);
	v = lo; opt("to send by the loopback (IPV6_MULTICAST_IF)", s, IPPROTO_IPV6, IPV6_MULTICAST_IF, &v, 4);
	send6("sent to the group with no scope", s, "ff02::fb", P, 0);
	got("who joined", r1, SP); got("who did not", r2, SP);
	v = 0; opt("not to come back (IPV6_MULTICAST_LOOP 0)", s, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &v, 4);
	send6("sent to the group", s, "ff02::fb", P, lo);
	got("who joined", r1, SP);
	v = lo; setsockopt(r1, IPPROTO_IPV6, IPV6_MULTICAST_IF, &v, 4);
	send6("sent to the group by one who joined", r1, "ff02::fb", P, 0);
	got("itself", r1, P); got("who joined the older way", r4, P); got("who did not", r2, P);
	return 0;
}
