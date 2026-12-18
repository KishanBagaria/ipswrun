// A virtual Mac's network as configd sets it up over its network card: en0's addresses as
// getifaddrs lists them, the DHCP lease IPConfiguration took, the name server the resolver is
// given and how reachable it is said to be, and the routes to an address of the subnet and to one
// beyond. What differs from one network to another (the address leased, the interface's number
// and hardware address) is left out, and an address of the network is said by its last byte.
// Measured in a virtual machine of macOS 27.2 (Virtualization's NAT network) once it was up; run
// with --network on a VirtualMac2,1. It waits up to a minute for configd to have set it all up.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <ifaddrs.h>
#include <resolv.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <SystemConfiguration/SCDynamicStoreCopyDHCPInfo.h>

// own is en0's address, which the network's DHCP server chose (the next its pool leaves free).
static struct in_addr own;

// last says en0's own address as such, another of the network 192.168.64.0/24 by its last byte,
// and another whole.
static void last(const char *what, struct in_addr a) {
	unsigned v = ntohl(a.s_addr);
	if (own.s_addr && a.s_addr == own.s_addr)
		printf("%s the address leased\n", what);
	else if ((v & 0xffffff00) == 0xc0a84000)
		printf("%s .%u\n", what, v & 0xff);
	else
		printf("%s %s\n", what, inet_ntoa(a));
}

static int leased(void) {
	struct ifaddrs *list, *i;
	int found = 0;
	if (getifaddrs(&list) != 0)
		return 0;
	for (i = list; i; i = i->ifa_next)
		if (strcmp(i->ifa_name, "en0") == 0 && i->ifa_addr && i->ifa_addr->sa_family == AF_INET) {
			own = ((struct sockaddr_in *)i->ifa_addr)->sin_addr;
			found = 1;
		}
	freeifaddrs(list);
	return found;
}

static void addresses(void) {
	struct ifaddrs *list, *i;
	getifaddrs(&list);
	for (i = list; i; i = i->ifa_next) {
		if (strcmp(i->ifa_name, "en0") != 0 || !i->ifa_addr)
			continue;
		switch (i->ifa_addr->sa_family) {
		case AF_LINK: {
			struct sockaddr_dl *d = (struct sockaddr_dl *)i->ifa_addr;
			printf("en0 link: flags %#x type %d name %.*s address of %d bytes\n", i->ifa_flags, d->sdl_type, d->sdl_nlen, d->sdl_data, d->sdl_alen);
			break;
		}
		case AF_INET:
			last("en0 inet:", ((struct sockaddr_in *)i->ifa_addr)->sin_addr);
			printf("  netmask %s", inet_ntoa(((struct sockaddr_in *)i->ifa_netmask)->sin_addr));
			last(" broadcast", ((struct sockaddr_in *)i->ifa_broadaddr)->sin_addr);
			break;
		case AF_INET6: {
			struct sockaddr_in6 *a = (struct sockaddr_in6 *)i->ifa_addr;
			if (!IN6_IS_ADDR_LINKLOCAL(&a->sin6_addr))
				continue; // the VM's network advertises a prefix of its host's, whose address is its own
			struct sockaddr_in6 *m = (struct sockaddr_in6 *)i->ifa_netmask;
			int bits = 0;
			for (int k = 0; k < 16; k++)
				bits += __builtin_popcount(m->sin6_addr.s6_addr[k]);
			printf("en0 inet6: a link-local address, prefix length %d, scope is en0's %d\n", bits, a->sin6_scope_id == if_nametoindex("en0"));
			break;
		}
		}
	}
	freeifaddrs(list);
}

static void lease(void) {
	CFDictionaryRef info = SCDynamicStoreCopyDHCPInfo(NULL, NULL);
	if (!info) {
		printf("no DHCP lease\n");
		return;
	}
	CFDataRef d;
	if ((d = DHCPInfoGetOptionData(info, 53)))
		printf("DHCP message type %d\n", CFDataGetBytePtr(d)[0]);
	if ((d = DHCPInfoGetOptionData(info, 51)) && CFDataGetLength(d) == 4) {
		const UInt8 *b = CFDataGetBytePtr(d);
		printf("lease time %u\n", b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
	}
	int codes[] = {1, 3, 6, 54};
	for (int k = 0; k < 4; k++) {
		if (!(d = DHCPInfoGetOptionData(info, codes[k])) || CFDataGetLength(d) % 4) {
			printf("option %d: none\n", codes[k]);
			continue;
		}
		for (CFIndex at = 0; at < CFDataGetLength(d); at += 4) {
			char what[32];
			struct in_addr a;
			memcpy(&a, CFDataGetBytePtr(d) + at, 4);
			snprintf(what, sizeof what, "option %d:", codes[k]);
			last(what, a);
		}
	}
	int others = 0;
	for (int code = 2; code < 255; code++)
		if (code != 3 && code != 6 && code != 51 && code != 53 && code != 54 && DHCPInfoGetOptionData(info, code))
			others++;
	printf("other options: %d\n", others);
	CFDateRef start = DHCPInfoGetLeaseStartTime(info), end = DHCPInfoGetLeaseExpirationTime(info);
	if (start && end)
		printf("lease lasts %.0f seconds\n", CFDateGetAbsoluteTime(end) - CFDateGetAbsoluteTime(start));
	CFRelease(info);
}

static void resolver(void) {
	res_state r = calloc(1, sizeof *r);
	if (res_ninit(r) != 0) {
		printf("res_ninit failed\n");
		return;
	}
	printf("name servers: %d\n", r->nscount);
	for (int k = 0; k < r->nscount; k++)
		last("name server", r->nsaddr_list[k].sin_addr);
	res_ndestroy(r);
	struct sockaddr_in ns = {sizeof ns, AF_INET};
	inet_pton(AF_INET, "192.168.64.1", &ns.sin_addr);
	SCNetworkReachabilityRef reach = SCNetworkReachabilityCreateWithAddress(NULL, (struct sockaddr *)&ns);
	SCNetworkReachabilityFlags flags = 0;
	if (reach && SCNetworkReachabilityGetFlags(reach, &flags))
		printf("the name server is reachable: %#x\n", flags);
	if (reach)
		CFRelease(reach);
}

struct answer {
	struct rt_msghdr h;
	char space[512];
};

// ask asks the routing socket the route to an address, as route get does, and is how many bytes
// the answer has (or less than none).
static ssize_t ask(const char *to, struct answer *m) {
	int s = socket(PF_ROUTE, SOCK_RAW, 0);
	memset(m, 0, sizeof *m);
	m->h.rtm_version = RTM_VERSION;
	m->h.rtm_type = RTM_GET;
	m->h.rtm_addrs = RTA_DST | RTA_IFP;
	m->h.rtm_seq = 1;
	struct sockaddr_in *dst = (struct sockaddr_in *)m->space;
	dst->sin_len = sizeof *dst;
	dst->sin_family = AF_INET;
	inet_pton(AF_INET, to, &dst->sin_addr);
	struct sockaddr_dl *ifp = (struct sockaddr_dl *)(m->space + sizeof *dst);
	ifp->sdl_len = sizeof *ifp;
	ifp->sdl_family = AF_LINK;
	m->h.rtm_msglen = sizeof m->h + sizeof *dst + sizeof *ifp;
	if (write(s, m, m->h.rtm_msglen) < 0) {
		close(s);
		return -1;
	}
	ssize_t n;
	do
		n = read(s, m, sizeof *m);
	while (n > 0 && (m->h.rtm_seq != 1 || m->h.rtm_pid != getpid()));
	close(s);
	return n;
}

static void route(const char *to) {
	struct answer m;
	ssize_t n = ask(to, &m);
	if (n < 0) {
		perror("route: write");
		return;
	}
	printf("route to %s: flags %#x addrs %#x mtu %u expire %s\n", to, m.h.rtm_flags, m.h.rtm_addrs, m.h.rtm_rmx.rmx_mtu, m.h.rtm_rmx.rmx_expire ? "set" : "none");
	char *at = m.space;
	for (int bit = 1; bit < 0x100 && at < (char *)&m + n; bit <<= 1) {
		if (!(m.h.rtm_addrs & bit))
			continue;
		struct sockaddr *sa = (struct sockaddr *)at;
		if (sa->sa_family == AF_INET) {
			char what[32];
			snprintf(what, sizeof what, "  %#x:", bit);
			last(what, ((struct sockaddr_in *)sa)->sin_addr);
		} else if (sa->sa_family == AF_LINK) {
			struct sockaddr_dl *d = (struct sockaddr_dl *)sa;
			printf("  %#x: link of type %d, name %.*s\n", bit, d->sdl_type, d->sdl_nlen, d->sdl_data);
		} else
			printf("  %#x: of length %d, family %d\n", bit, sa->sa_len, sa->sa_family);
		at += sa->sa_len ? (sa->sa_len + 3) & ~3 : 4;
	}
}

// ready says whether configd has set the network up: en0 has its address, the lease is in its
// store, the resolver has a name server and there is a default route. IPConfiguration gives en0
// its address before it publishes the lease, and configd makes the route and the resolver's
// configuration after that.
static int ready(void) {
	if (!leased())
		return 0;
	CFDictionaryRef info = SCDynamicStoreCopyDHCPInfo(NULL, NULL);
	if (!info)
		return 0;
	CFRelease(info);
	res_state r = calloc(1, sizeof *r);
	int servers = res_ninit(r) == 0 ? r->nscount : 0;
	res_ndestroy(r);
	free(r);
	struct answer m;
	return servers > 0 && ask("17.1.1.1", &m) > 0 && m.h.rtm_errno == 0 && (m.h.rtm_flags & RTF_GATEWAY);
}

int main(void) {
	for (int k = 0; k < 60 && !ready(); k++)
		sleep(1);
	addresses();
	lease();
	resolver();
	route("192.168.64.200");
	route("17.1.1.1");
	return 0;
}
