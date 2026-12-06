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
		unsigned char b[40] = {1, 11, 0, 0, 0, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'};
		for (int len = 0; len <= 40; len += len < 4 ? 1 : 9) {
			int r = setsockopt(s, SOL_SOCKET, 0x1109, b, len);
			printf(" %d bytes: %s;", len, r ? strerror(errno) : "0");
		}
		printf("\n");
		if (!six) {
			unsigned char src[32], dst[32], aux[32];
			memset(src, 0xee, sizeof src), memset(dst, 0xee, sizeof dst), memset(aux, 0xee, sizeof aux);
			struct cinfo c = {0xffffffff, 0, 0, 0, (uintptr_t)src, sizeof src, 0, (uintptr_t)dst, sizeof dst, 0, (uintptr_t)aux, sizeof aux, 0};
			int r = ioctl(s, 0xc0407398, &c);
			printf("SIOCGCONNINFO: %s flags 0x%x interface %u error %d source %u bytes", r ? strerror(errno) : "0", c.flags, c.ifindex, c.error, c.srclen);
			for (unsigned i = 0; i < c.srclen && i < sizeof src; i++) printf(" %02x", src[i]);
			printf("; destination %u bytes", c.dstlen);
			for (unsigned i = 0; i < c.dstlen && i < sizeof dst; i++) printf(" %02x", dst[i]);
			printf("; more of kind %u, %u bytes, first %02x\n", c.auxtype, c.auxlen, aux[0]);
		}
		close(s);
	}
	return 0;
}
