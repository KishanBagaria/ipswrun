// What the release's own network tools ask as they start, found by the survey of its binaries:
// shutdown of a socket whose connection was refused (the LDAP tools), the range a port of the
// kernel's choosing is to be from (the RPC tools), where a datagram was sent to (dig, nsupdate),
// and which persona the process has (whatever looks a name up). It prints the same natively on
// a Mac as under ipswrun.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
static const char *e(long r) { static char t[6][40]; static int n; char *x = t[n++ % 6]; if (r < 0) snprintf(x, 40, "E%d", errno); else snprintf(x, 40, "%ld", r); return x; }
static int deadport(int fam) { int s = socket(fam, SOCK_STREAM, 0); struct sockaddr_storage a = {0}; socklen_t l = fam == AF_INET ? 16 : 28; ((struct sockaddr *)&a)->sa_len = l; ((struct sockaddr *)&a)->sa_family = fam;
	if (fam == AF_INET) ((struct sockaddr_in *)&a)->sin_addr.s_addr = htonl(INADDR_LOOPBACK); else ((struct sockaddr_in6 *)&a)->sin6_addr.s6_addr[15] = 1;
	bind(s, (void *)&a, l); getsockname(s, (void *)&a, &l); close(s); return ntohs(((struct sockaddr_in *)&a)->sin_port); }
static int refused(int fam) { int p = deadport(fam), s = socket(fam, SOCK_STREAM, 0); struct sockaddr_storage a = {0}; socklen_t l = fam == AF_INET ? 16 : 28; ((struct sockaddr *)&a)->sa_len = l; ((struct sockaddr *)&a)->sa_family = fam; ((struct sockaddr_in *)&a)->sin_port = htons(p);
	if (fam == AF_INET) ((struct sockaddr_in *)&a)->sin_addr.s_addr = htonl(INADDR_LOOPBACK); else ((struct sockaddr_in6 *)&a)->sin6_addr.s6_addr[15] = 1;
	connect(s, (void *)&a, l); return s; }
static void range(const char *what, int fam, int type) {
	int level = fam == AF_INET ? IPPROTO_IP : IPPROTO_IPV6, opt = fam == AF_INET ? 19 : 14, s = socket(fam, type, 0), v = -7; socklen_t l = sizeof v;
	printf("%s: at first %s", what, e(getsockopt(s, level, opt, &v, &l))); printf(" %d in %u;", v, l);
	for (int set = 0; set < 4; set++) { int g = -7; l = sizeof g; int r = setsockopt(s, level, opt, &set, sizeof set); printf(" told %d: %s", set, e(r)); getsockopt(s, level, opt, &g, &l); printf(", then %d;", g); }
	int other = fam == AF_INET ? 14 : 19, lv = fam == AF_INET ? IPPROTO_IPV6 : IPPROTO_IP; v = -7; l = sizeof v; printf(" the other domain's: %s", e(getsockopt(s, lv, other, &v, &l)));
	for (int set = 0; set < 3; set++) { int t = socket(fam, type, 0); setsockopt(t, level, opt, &set, sizeof set); struct sockaddr_storage a = {0}; socklen_t n = fam == AF_INET ? 16 : 28; ((struct sockaddr *)&a)->sa_len = n; ((struct sockaddr *)&a)->sa_family = fam;
		int r = bind(t, (void *)&a, n); getsockname(t, (void *)&a, &n); int p = ntohs(((struct sockaddr_in *)&a)->sin_port); printf("; bound with %d: %s, a port %s", set, e(r), r ? "none" : p < 1024 ? "below 1024" : p < 49152 ? "below 49152" : "from 49152"); close(t); }
	printf("\n"); close(s);
}
int main(void) {
	setvbuf(stdout, 0, _IONBF, 0);
	for (int fam = AF_INET; fam <= AF_INET6; fam += AF_INET6 - AF_INET) for (int how = 0; how < 3; how++) { int s = refused(fam); printf("family %d, refused, shutdown %d: %s, again: %s\n", fam, how, e(shutdown(s, how)), e(shutdown(s, how))); close(s); }
	range("TCP of the older domain", AF_INET, SOCK_STREAM); range("UDP of the older", AF_INET, SOCK_DGRAM); range("TCP of the newer", AF_INET6, SOCK_STREAM); range("UDP of the newer", AF_INET6, SOCK_DGRAM);
	{ // where a datagram was sent to (IPV6_RECVPKTINFO, 61)
		int a = socket(AF_INET6, SOCK_DGRAM, 0), b = socket(AF_INET6, SOCK_DGRAM, 0), one = 1, g = -7; socklen_t l = sizeof g;
		printf("told to say where a datagram was sent to: %s", e(setsockopt(a, IPPROTO_IPV6, 61, &one, 4))); getsockopt(a, IPPROTO_IPV6, 61, &g, &l); printf(", then %d", g);
		struct sockaddr_in6 n = {.sin6_len = 28, .sin6_family = AF_INET6}; n.sin6_addr.s6_addr[15] = 1; bind(a, (void *)&n, 28); socklen_t nl = 28; getsockname(a, (void *)&n, &nl);
		sendto(b, "hello", 5, 0, (void *)&n, 28); struct pollfd p = {a, POLLIN, 0}; poll(&p, 1, 3000);
		unsigned char c[128]; char d[16]; struct iovec v = {d, sizeof d}; struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
		long r = recvmsg(a, &m, 0); printf("; a datagram: %s, beside %u bytes:", e(r), (unsigned)m.msg_controllen);
		for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) { printf(" [len %u level %d type %d:", (unsigned)h->cmsg_len, h->cmsg_level, h->cmsg_type); for (unsigned i = 0; i < h->cmsg_len - CMSG_LEN(0) && i < 24; i++) printf(" %02x", CMSG_DATA(h)[i]); printf("]"); }
		printf("\n");
	}
	{ unsigned char info[512]; unsigned id; size_t idlen = 1;
	  printf("which persona:");
	  for (int version = 0; version < 4; version++) { memset(info, 0, sizeof info); *(unsigned *)info = version; id = getpid(); printf(" of the process itself, told version %d: %s;", version, e(syscall(494, 6, 0, info, &id, &idlen, 0))); }
	  memset(info, 0, sizeof info); *(unsigned *)info = 2; id = 1; printf(" of launchd: %s;", e(syscall(494, 6, 0, info, &id, &idlen, 0)));
	  id = 999999; printf(" of no process: %s;", e(syscall(494, 6, 0, info, &id, &idlen, 0)));
	  id = getpid(); printf(" with nowhere to answer: %s; with no word of whom: %s\n", e(syscall(494, 6, 0, 0, &id, &idlen, 0)), e(syscall(494, 6, 0, info, 0, &idlen, 0))); }
	{ unsigned char info[512]; static const unsigned ids[] = {0, 0xffffffff, 1, 501, 0x7fffffff}; unsigned id; size_t idlen = 1;
	  printf("what a persona is, by its number:");
	  for (int i = 0; i < 5; i++) { memset(info, 0, sizeof info); *(unsigned *)info = 2; id = ids[i]; printf(" of %#x: %s;", ids[i], e(syscall(494, 5, 0, info, &id, &idlen, 0))); }
	  id = 501; printf(" with nowhere to answer: %s; with no number: %s\n", e(syscall(494, 5, 0, 0, &id, &idlen, 0)), e(syscall(494, 5, 0, info, 0, &idlen, 0))); }
	return 0;
}
