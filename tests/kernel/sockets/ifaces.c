// The machine's network interfaces as the kernel lists them (sysctl CTL_NET, PF_ROUTE,
// NET_RT_IFLIST and NET_RT_IFLIST2), what getifaddrs and if_nametoindex make of the list, and
// what a datagram socket is told of one asked about by its name, as ifconfig asks:
// of the loopback, lo0, which every machine has as its first. What a machine has more is left
// out, so that it prints the same natively on a Mac as under ipswrun: other interfaces,
// addresses on the loopback other than the three it starts with, and the two groups
// mDNSResponder has it listen to. What counts (packets, bytes, when it last changed) is not
// printed, but that it last changed at a whole second no earlier than the machine came up.
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <time.h>

static unsigned u16(const unsigned char *b) { return b[0] | b[1] << 8; }
static unsigned u32(const unsigned char *b) { return b[0] | b[1] << 8 | b[2] << 16 | (unsigned)b[3] << 24; }

static void hex(const unsigned char *b, int from, int to) {
	for (int i = from; i < to; i++) printf("%s%02x", i % 4 ? "" : " ", b[i]);
}

// Whether a message is of what every machine has.
static int kept(const unsigned char *m) {
	static const unsigned char local[4] = {127, 0, 0, 1}, names4[4] = {224, 0, 0, 251};
	if (m[3] == 12) { // an address: after the header the mask, then the address
		const unsigned char *address = m + 20 + (m[20] ? (m[20] + 3) / 4 * 4 : 4);
		return address[1] != AF_INET || !memcmp(address + 4, local, 4);
	}
	if (m[3] == 19) { // a group: after the header the interface's name, then the group
		const unsigned char *group = m + 20 + 20;
		if (group[1] == AF_INET) return memcmp(group + 4, names4, 4) != 0;
		return !(group[8] == 0xff && group[9] == 2 && group[23] == 0xfb && group[22] == 0 && group[20] == 0);
	}
	return 1;
}

static void list(int op, int family, int index) {
	int mib[6] = {CTL_NET, PF_ROUTE, 0, family, op, index};
	size_t size = 0;
	int r = sysctl(mib, 6, NULL, &size, NULL, 0);
	printf("the list %d of the family %d and the interface %d: %s", op, family, index, r ? strerror(errno) : "sized");
	if (r) {
		printf("\n");
		return;
	}
	unsigned char *b = malloc(size + 1);
	size_t got = size + 1, less = size ? size - 1 : 0;
	r = sysctl(mib, 6, b, &got, NULL, 0);
	printf(", read: %s, all of what was sized: %d", r ? strerror(errno) : "0", got == size);
	if (size) {
		unsigned char small[4096];
		memset(small, 0xee, sizeof small);
		r = sysctl(mib, 6, small, &less, NULL, 0);
		printf("; into a byte less: %s, a length of %zu, written: %d", r ? strerror(errno) : "0", less, small[0] != 0xee);
	}
	printf("\n");
	struct timeval boot;
	size_t n = sizeof boot;
	sysctlbyname("kern.boottime", &boot, &n, NULL, 0);
	for (size_t at = 0; at < got && u16(b + at); at += u16(b + at)) {
		const unsigned char *m = b + at;
		int length = u16(m);
		if (!kept(m)) continue;
		printf("  %d bytes of the kind %d:", length, m[3]);
		if (m[3] == 14 || m[3] == 18) { // an interface: its counts and its time are not printed
			int counts = m[3] == 14 ? 36 : 56, time_at = m[3] == 14 ? 88 : 152;
			hex(m, 0, counts);
			printf(" ...");
			hex(m, time_at + 8, length);
			long changed = u32(m + time_at);
			printf("; last changed at a whole second %d, no earlier than the machine came up %d and not after now %d", u32(m + time_at + 4) == 0, changed >= boot.tv_sec, changed <= time(NULL));
		} else {
			hex(m, 0, length);
		}
		printf("\n");
	}
	free(b);
}

// One request about an interface by its name, of a datagram socket: what it comes to and what
// it leaves after the name. With an address of the newer domain where one is asked about.
static void asked(int fd, const char *on, unsigned long request, const char *what, const char *name, const char *six) {
	unsigned char b[1024];
	int size = (request >> 16) & 0x1fff, last = 16;
	memset(b, 0, sizeof b);
	strcpy((char *)b, name);
	if (six) {
		struct sockaddr_in6 *a = (void *)(b + 16);
		a->sin6_len = sizeof *a;
		a->sin6_family = AF_INET6;
		inet_pton(AF_INET6, six, &a->sin6_addr);
		if (a->sin6_addr.s6_addr[0] == 0xfe) a->sin6_scope_id = 1;
	}
	int r = ioctl(fd, request, b);
	printf("  %s of \"%s\"%s%s by a socket of %s: %s;", what, name, six ? " and " : "", six ? six : "", on, r ? strerror(errno) : "0");
	if (request == 0xc030694c && !r) memset(b + 16 + 12, 0, 4); // for how long a neighbour is taken to be there: the kernel draws it
	for (int i = 16; i < size; i++)
		if (b[i]) last = i + 1;
	hex(b, 16, last);
	printf("\n");
}

int main(void) {
	char name[IF_NAMESIZE + 1] = "";
	printf("the number of lo0: %u; of one there is not: %u", if_nametoindex("lo0"), if_nametoindex("nope"));
	printf(" (%s); the name of 1: %s", strerror(errno), if_indextoname(1, name) ? name : strerror(errno));
	printf("; of 9999: %s\n", if_indextoname(9999, name) ? name : strerror(errno));

	struct ifaddrs *all = NULL;
	printf("getifaddrs: %d\n", getifaddrs(&all));
	for (struct ifaddrs *i = all; i; i = i->ifa_next) {
		if (strcmp(i->ifa_name, "lo0") || !i->ifa_addr) continue;
		char said[64] = "", mask[64] = "";
		int family = i->ifa_addr->sa_family;
		if (family == AF_INET) {
			struct sockaddr_in *in = (void *)i->ifa_addr;
			if (in->sin_addr.s_addr != htonl(INADDR_LOOPBACK)) continue;
			inet_ntop(AF_INET, &in->sin_addr, said, sizeof said);
			inet_ntop(AF_INET, &((struct sockaddr_in *)i->ifa_netmask)->sin_addr, mask, sizeof mask);
			printf("  lo0, flags %#x: %s, mask %s, and the other end or the broadcast: %d\n", i->ifa_flags, said, mask, i->ifa_dstaddr != NULL);
		} else if (family == AF_INET6) {
			struct sockaddr_in6 *in = (void *)i->ifa_addr;
			inet_ntop(AF_INET6, &in->sin6_addr, said, sizeof said);
			inet_ntop(AF_INET6, &((struct sockaddr_in6 *)i->ifa_netmask)->sin6_addr, mask, sizeof mask);
			printf("  lo0, flags %#x: %s of the scope %u, mask %s\n", i->ifa_flags, said, in->sin6_scope_id, mask);
		} else {
			struct if_data *data = i->ifa_data;
			printf("  lo0, flags %#x: of the family %d, an address of %d bytes; of the type %d, sending at most %u\n", i->ifa_flags, family, i->ifa_addr->sa_len, data ? data->ifi_type : -1, data ? data->ifi_mtu : 0);
		}
	}
	freeifaddrs(all);

	for (int op = 3; op <= 6; op += 3)
		for (int family = 0; family <= 4; family++)
			list(op, (int[]){0, AF_INET, AF_INET6, AF_LINK, 99}[family], 1);
	list(3, 0, 9999);
	list(6, 0, 9999);
	list(3, 0, -1);

	int five[5] = {CTL_NET, PF_ROUTE, 0, 0, 3}, seven[7] = {CTL_NET, PF_ROUTE, 0, 0, 3, 1, 0}, other[6] = {CTL_NET, PF_ROUTE, 6, 0, 3, 1}, six[6] = {CTL_NET, PF_ROUTE, 0, 0, 3, 1};
	size_t n = 0, with = 0;
	int one = 1;
	printf("asked by five numbers: %s", sysctl(five, 5, NULL, &n, NULL, 0) ? strerror(errno) : "0");
	printf("; by seven: %s", sysctl(seven, 7, NULL, &n, NULL, 0) ? strerror(errno) : "0");
	sysctl(six, 6, NULL, &n, NULL, 0);
	printf("; with another third number: %s", sysctl(other, 6, NULL, &with, NULL, 0) ? strerror(errno) : "0");
	printf(", as long: %d; written to: %s", with == n, sysctl(six, 6, NULL, NULL, &one, sizeof one) ? strerror(errno) : "0");
	printf("; asked with nowhere for the length: %s\n", sysctl(six, 6, NULL, NULL, NULL, 0) ? strerror(errno) : "0");

	int older = socket(AF_INET, SOCK_DGRAM, 0), newer = socket(AF_INET6, SOCK_DGRAM, 0);
	static const struct {
		unsigned long request;
		const char *what;
	} plain[] = {{0xc0206911, "the flags"}, {0xc0206933, "the most it sends"}, {0xc0206917, "the metric"}, {0xc02069cc, "whether it is constrained"}, {0xc020695b, "what it can do"}, {0xc0206921, "the address"}, {0xc0206923, "the broadcast address"}, {0xc0206925, "the mask"}, {0xc020693f, "a tunnel's source"}, {0xc120693f, "a tunnel's source of the newer domain"}, {0xc02c6948, "the medium"}, {0xc331693d, "the driver's status"}, {0xc02469c9, "the address translated to"}, {0xc06069c1, "the prefix translated by"}, {0xc030694c, "how it finds its neighbours"}};
	printf("asked of an interface by its name:\n");
	for (int i = 0; i < 15; i++) {
		asked(older, "the older domain", plain[i].request, plain[i].what, "lo0", NULL);
		asked(newer, "the newer domain", plain[i].request, plain[i].what, "lo0", NULL);
		asked(older, "the older domain", plain[i].request, plain[i].what, "nope0", NULL);
	}
	asked(newer, "the newer domain", 0xc0206911, "the flags", "", NULL);
	// What an interface is used for (SIOCGIFFUNCTIONALTYPE), as mDNSResponder asks of each.
	asked(older, "the older domain", 0xc02069ad, "what it is used for", "lo0", NULL);
	asked(newer, "the newer domain", 0xc02069ad, "what it is used for", "lo0", NULL);
	asked(older, "the older domain", 0xc02069ad, "what it is used for", "nope0", NULL);
	asked(older, "the older domain", 0xc02069ad, "what it is used for", "", NULL);
	for (int i = 0; i < 2; i++) {
		unsigned long request = i ? 0xc1206951 : 0xc1206949;
		const char *what = i ? "for how long an address is its" : "the flags of an address";
		asked(newer, "the newer domain", request, what, "lo0", "::1");
		asked(newer, "the newer domain", request, what, "lo0", "fe80::1");
		asked(newer, "the newer domain", request, what, "lo0", "::2");
		asked(older, "the older domain", request, what, "lo0", "::1");
		asked(newer, "the newer domain", request, what, "nope0", "::1");
	}
	return 0;
}
