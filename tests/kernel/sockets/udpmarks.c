// What Network.framework tells a datagram socket of the Internet (UDP) before it uses one for
// QUIC, of a socket just made in the older domain and the newer: that it is not to fall back to
// another network (SO_NOAPNFALLBK), said back as the option's own number; what it is for
// (SO_NECP_ATTRIBUTES), taken at every length; and, of one of the older domain, what it says of
// its connection (SIOCGCONNINFO). It prints the same natively on a Mac as under ipswrun. Of one
// connected beyond the machine, which needs a network, see udp.go's udpConnInfo.
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
struct cinfo { uint32_t id, flags, ifindex; int32_t error; uint64_t src; uint32_t srclen, pad1; uint64_t dst; uint32_t dstlen, auxtype; uint64_t aux; uint32_t auxlen, pad2; };
static void get(int s, int which) {
	int v = -7; socklen_t l = sizeof v;
	if (getsockopt(s, SOL_SOCKET, which, &v, &l)) printf(" get: %s;", strerror(errno));
	else printf(" get: 0x%x (%u bytes);", v, l);
}
// asks is SIOCGCONNINFO of a socket, of the connection of that number, with that much room for
// each address (and nowhere to put it where the room is below zero, with 32 said).
static void asks(const char *what, int s, uint32_t id, int room) {
	unsigned char src[32], dst[32], aux[32];
	memset(src, 0xee, sizeof src), memset(dst, 0xee, sizeof dst), memset(aux, 0xee, sizeof aux);
	struct cinfo c = {id, 0, 0, 0, room < 0 ? 0 : (uintptr_t)src, room < 0 ? 32 : room, 0, room < 0 ? 0 : (uintptr_t)dst, room < 0 ? 32 : room, 0, (uintptr_t)aux, sizeof aux, 0};
	int r = ioctl(s, 0xc0407398, &c);
	printf("SIOCGCONNINFO %s: %s flags 0x%x interface %s error %d source %u bytes", what, r ? strerror(errno) : "0", c.flags, c.ifindex ? "one" : "none", c.error, c.srclen);
	for (unsigned i = 0; i < sizeof src && src[i] != 0xee; i++) printf(" %02x", src[i]);
	printf("; destination %u bytes", c.dstlen);
	for (unsigned i = 0; i < sizeof dst && dst[i] != 0xee; i++) printf(" %02x", dst[i]);
	printf("; more of kind %u, %u bytes, first %02x\n", c.auxtype, c.auxlen, aux[0]);
}
int main(void) {
	for (int six = 0; six < 2; six++) {
		int s = socket(six ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
		printf("== family %d\nSO_NOAPNFALLBK:", six ? AF_INET6 : AF_INET);
		get(s, 0x20000);
		int values[] = {1, 5, 0};
		for (int i = 0; i < 3; i++) {
			int r = setsockopt(s, SOL_SOCKET, 0x20000, &values[i], 4);
			printf(" set %d: %s;", values[i], r ? strerror(errno) : "0");
			get(s, 0x20000);
		}
		printf("\nSO_NECP_ATTRIBUTES:");
		static unsigned char b[8192] = {1, 11, 0, 0, 0, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'};
		int lens[] = {0, 1, 2, 3, 4, 13, 22, 31, 40, 41, 64, 252, 253, 254, 255, 256, 257, 512, 1024, 4096, 8192};
		for (unsigned i = 0; i < sizeof lens / sizeof *lens; i++) {
			int r = setsockopt(s, SOL_SOCKET, 0x1109, b, lens[i]);
			printf(" %d bytes: %s;", lens[i], r ? strerror(errno) : "0");
		}
		printf("\n");
		if (!six) {
			asks("of any connection", s, 0xffffffff, 32);
			asks("of connection 0", s, 0, 32);
			asks("of connection 1", s, 1, 32);
			asks("of connection 2", s, 2, 32);
			asks("with room for 0", s, 0, 0);
			asks("with room for 8", s, 0, 8);
			asks("with room for 16", s, 0, 16);
			asks("with nowhere to put them", s, 0, -1);
		}
		close(s);
	}
	return 0;
}
