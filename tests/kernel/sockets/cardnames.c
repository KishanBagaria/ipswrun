// Names over a virtual Mac's network card, which Apple's mDNSResponder answers through the
// network's name server, and a datagram socket bound to the card's interface (IP_BOUND_IF): it
// says it back, and still sends to and takes from the loopback. Measured in a virtual machine of
// macOS 27.3 (Virtualization's NAT network) once it was up, but for the names: that VM's network
// led nowhere beyond its host, so it found none, and what is recorded of them is what a run
// found through the host's name server (example.com has addresses of the older domain, and
// nothing.invalid none). Run with --network on a VirtualMac2,1. It waits up to a minute for
// configd to have set up the name server and the default route.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <netdb.h>
#include <resolv.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#ifndef IP_BOUND_IF
#define IP_BOUND_IF 25
#endif

// ready says whether configd has set up the name server and the default route, without which
// mDNSResponder's path to the name server is not satisfied and it answers at once that there is
// no such name.
static int ready(void) {
	res_state r = calloc(1, sizeof *r);
	int servers = res_ninit(r) == 0 ? r->nscount : 0;
	res_ndestroy(r);
	free(r);
	if (servers == 0)
		return 0;
	int s = socket(PF_ROUTE, SOCK_RAW, 0);
	struct {
		struct rt_msghdr h;
		struct sockaddr_in dst;
		char space[512];
	} m;
	memset(&m, 0, sizeof m);
	m.h.rtm_version = RTM_VERSION;
	m.h.rtm_type = RTM_GET;
	m.h.rtm_addrs = RTA_DST;
	m.h.rtm_seq = 1;
	m.dst.sin_len = sizeof m.dst;
	m.dst.sin_family = AF_INET;
	inet_pton(AF_INET, "17.1.1.1", &m.dst.sin_addr);
	m.h.rtm_msglen = sizeof m.h + sizeof m.dst;
	ssize_t n = write(s, &m, m.h.rtm_msglen) < 0 ? -1 : 0;
	while (n == 0 && (n = read(s, &m, sizeof m)) > 0 && (m.h.rtm_seq != 1 || m.h.rtm_pid != getpid()))
		n = 0;
	close(s);
	return n > 0 && m.h.rtm_errno == 0 && (m.h.rtm_flags & RTF_GATEWAY);
}

static void lookup(const char *name, int family) {
	struct addrinfo hints = {0}, *list, *i;
	hints.ai_family = family;
	hints.ai_socktype = SOCK_STREAM;
	int r = getaddrinfo(name, "80", &hints, &list);
	if (r != 0) {
		printf("%s (%s): %s\n", name, family == AF_INET ? "older" : family == AF_INET6 ? "newer" : "either", gai_strerror(r));
		return;
	}
	int four = 0, six = 0;
	for (i = list; i; i = i->ai_next) {
		four += i->ai_family == AF_INET;
		six += i->ai_family == AF_INET6;
	}
	freeaddrinfo(list);
	printf("%s (%s): addresses of the older domain %s, of the newer %s\n", name, family == AF_INET ? "older" : family == AF_INET6 ? "newer" : "either", four ? "some" : "none", six ? "some" : "none");
}

int main(void) {
	for (int k = 0; k < 60 && !ready(); k++)
		sleep(1);
	unsigned en0 = if_nametoindex("en0");
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	int r = setsockopt(s, IPPROTO_IP, IP_BOUND_IF, &en0, sizeof en0);
	unsigned got = 0;
	socklen_t l = sizeof got;
	getsockopt(s, IPPROTO_IP, IP_BOUND_IF, &got, &l);
	printf("bound to en0: %d, says en0's %d\n", r, got == en0);
	int receiver = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in a = {sizeof a, AF_INET};
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	bind(receiver, (struct sockaddr *)&a, sizeof a);
	socklen_t al = sizeof a;
	getsockname(receiver, (struct sockaddr *)&a, &al);
	printf("receiver bound to en0: %d\n", setsockopt(receiver, IPPROTO_IP, IP_BOUND_IF, &en0, sizeof en0));
	struct timeval tv = {2, 0};
	setsockopt(receiver, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	ssize_t n = sendto(s, "x", 1, 0, (struct sockaddr *)&a, sizeof a);
	char c;
	ssize_t m = recv(receiver, &c, 1, 0);
	printf("to the loopback from en0's: sent %zd, taken %zd\n", n, m);
	close(s);
	close(receiver);

	lookup("example.com", AF_INET);
	lookup("example.com", AF_UNSPEC);
	lookup("nothing.invalid", AF_UNSPEC);
	return 0;
}
