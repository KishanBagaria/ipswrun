// What TCP says of a socket just made and of one that listens (TCP_INFO, 0x200, and
// TCP_CONNECTION_INFO, 0x106), in both domains: how long the answer is and each word of it that
// is not nothing. Of a connection it says sequence numbers, windows and times, which are not
// the same twice and are not asked here. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static void said(const char *what, int s, int option) {
	unsigned char b[600]; socklen_t l = sizeof b; memset(b, 0, sizeof b);
	printf("%s, %#x:", what, option);
	if (getsockopt(s, IPPROTO_TCP, option, b, &l)) { printf(" E%d\n", errno); return; }
	printf(" %u bytes;", l);
	for (unsigned i = 0; i + 4 <= l; i += 4) { unsigned v; memcpy(&v, b + i, 4); if (v) printf(" +%u %#x", i, v); }
	unsigned char few[8]; l = sizeof few; int r = getsockopt(s, IPPROTO_TCP, option, few, &l); printf("; in 8 bytes: %s %u\n", r ? "refused" : "given", l);
}
int main(void) {
	setvbuf(stdout, 0, _IONBF, 0);
	for (int six = 0; six < 2; six++) for (int option = 0x200; option >= 0x106; option -= 0x200 - 0x106) {
		int family = six ? AF_INET6 : AF_INET, f = socket(family, SOCK_STREAM, 0), l = socket(family, SOCK_STREAM, 0);
		struct sockaddr_storage a = {0}; socklen_t n = six ? 28 : 16; ((struct sockaddr *)&a)->sa_len = n; ((struct sockaddr *)&a)->sa_family = family;
		if (six) ((struct sockaddr_in6 *)&a)->sin6_addr.s6_addr[15] = 1; else ((struct sockaddr_in *)&a)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		bind(l, (void *)&a, n); listen(l, 1);
		said(six ? "the newer domain, just made" : "the older domain, just made", f, option);
		said(six ? "the newer domain, listening" : "the older domain, listening", l, option);
		close(f); close(l);
	}
	return 0;
}
