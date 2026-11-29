// A datagram socket of the Internet (UDP) as it is made, with no name and connected to nobody,
// in the older domain and the newer: which protocols make one, and what everything says of it
// that can be asked without giving it a name. ICMP's are left out: a Mac makes them and
// ipswrun stops there. It prints the same natively on a Mac as under ipswrun.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>
static const char *e(long r) { static char t[8][64]; static int n; char *x = t[n++ % 8]; if (r < 0) snprintf(x, 64, "%s", strerror(errno)); else snprintf(x, 64, "%ld", r); return x; }
static void opt(int s, const char *name, int level, int which) {
	unsigned char b[32]; socklen_t len = sizeof b; memset(b, 0x55, sizeof b);
	if (getsockopt(s, level, which, b, &len)) { printf(" %s: %s;", name, strerror(errno)); return; }
	printf(" %s: %u bytes", name, len); for (unsigned i = 0; i < len && i < 16; i++) printf(" %02x", b[i]); printf(";");
}
static void one(int family) {
	printf("== family %d\n", family);
	for (int proto = 0; proto < 260; proto++) {
		if (proto > 60 && proto < 250 && proto != 136 && proto != 132) continue;
		if (proto == (family == AF_INET ? 1 : 58)) continue; // ICMP's, which a Mac makes and ipswrun stops at
		int s = socket(family, SOCK_DGRAM, proto);
		if (proto == 0 || proto == 17 || s < 0 && errno != EPROTONOSUPPORT || s >= 0) printf("protocol %d: %s\n", proto, s < 0 ? strerror(errno) : "made");
		if (s >= 0) close(s);
	}
	printf("of the kind raw, protocol 0: %s; 17: %s; 255: %s; a pair: ", e(socket(family, SOCK_RAW, 0) < 0 ? -1 : 0), e(socket(family, SOCK_RAW, 17) < 0 ? -1 : 0), e(socket(family, SOCK_RAW, 255) < 0 ? -1 : 0));
	int two[2]; printf("%s\n", e(socketpair(family, SOCK_DGRAM, 0, two)));
	int s = socket(family, SOCK_DGRAM, 0);
	unsigned char b[64]; socklen_t len = sizeof b; memset(b, 0x55, sizeof b);
	int r = getsockname(s, (void *)b, &len);
	printf("name: %s, %u bytes:", e(r), len); for (unsigned i = 0; i < len && i < 28; i++) printf(" %02x", b[i]);
	len = sizeof b; printf("\npeer: %s\n", e(getpeername(s, (void *)b, &len)));
	struct stat st; fstat(s, &st);
	printf("fstat: mode %o, size %lld, blocks of %d, links %d\n", st.st_mode, (long long)st.st_size, (int)st.st_blksize, (int)st.st_nlink);
	struct pollfd pf = {s, POLLIN | POLLOUT | POLLPRI | POLLRDBAND | POLLWRBAND, 0};
	printf("poll: %s, events %x\n", e(poll(&pf, 1, 0)), pf.revents);
	fd_set rd, wr, ex; FD_ZERO(&rd); FD_ZERO(&wr); FD_ZERO(&ex); FD_SET(s, &rd); FD_SET(s, &wr); FD_SET(s, &ex);
	struct timeval none = {0, 0};
	printf("select: %s, read %d write %d except %d\n", e(select(s + 1, &rd, &wr, &ex, &none)), FD_ISSET(s, &rd), FD_ISSET(s, &wr), FD_ISSET(s, &ex));
	int kq = kqueue(); struct kevent ch[2], ev[4]; struct timespec zero = {0, 0};
	EV_SET(&ch[0], s, EVFILT_READ, EV_ADD, 0, 0, 0); EV_SET(&ch[1], s, EVFILT_WRITE, EV_ADD, 0, 0, 0);
	int n = kevent(kq, ch, 2, ev, 4, &zero);
	printf("kqueue: %s;", e(n)); for (int i = 0; i < n; i++) printf(" filter %d flags %x fflags %x data %ld;", ev[i].filter, ev[i].flags, ev[i].fflags, (long)ev[i].data); printf("\n");
	close(kq);
	printf("options:");
	opt(s, "type", SOL_SOCKET, SO_TYPE); opt(s, "error", SOL_SOCKET, SO_ERROR); opt(s, "sndbuf", SOL_SOCKET, SO_SNDBUF); opt(s, "rcvbuf", SOL_SOCKET, SO_RCVBUF); opt(s, "nread", SOL_SOCKET, SO_NREAD); opt(s, "nwrite", SOL_SOCKET, SO_NWRITE);
	opt(s, "reuseaddr", SOL_SOCKET, SO_REUSEADDR); opt(s, "reuseport", SOL_SOCKET, SO_REUSEPORT); opt(s, "broadcast", SOL_SOCKET, SO_BROADCAST); opt(s, "nosigpipe", SOL_SOCKET, SO_NOSIGPIPE); opt(s, "acceptconn", SOL_SOCKET, SO_ACCEPTCONN);
	opt(s, "linger", SOL_SOCKET, SO_LINGER); opt(s, "rcvtimeo", SOL_SOCKET, SO_RCVTIMEO); opt(s, "sndtimeo", SOL_SOCKET, SO_SNDTIMEO); opt(s, "keepalive", SOL_SOCKET, SO_KEEPALIVE); opt(s, "v6only", IPPROTO_IPV6, IPV6_V6ONLY); opt(s, "tos", IPPROTO_IP, IP_TOS); opt(s, "ttl", IPPROTO_IP, IP_TTL); opt(s, "nodelay", IPPROTO_TCP, 1);
	printf("\n");
	int v = -1; printf("ioctl FIONREAD: %s, %d; ", e(ioctl(s, FIONREAD, &v)), v);
	v = 0; printf("FIONBIO 0: %s; FIODTYPE: %s; ", e(ioctl(s, FIONBIO, &v)), e(ioctl(s, 0x4004667a, &v)));
	struct { char x[128]; } tt; printf("TIOCGETA: %s; TIOCGWINSZ: %s\n", e(ioctl(s, 0x40487413, &tt)), e(ioctl(s, 0x40087468, &tt)));
	printf("flags: %x; ", fcntl(s, F_GETFL));
	printf("listen: %s; accept: %s; ", e(listen(s, 1)), e(accept(s, NULL, NULL)));
	printf("write: %s; send: %s; ", e(write(s, "x", 1)), e(send(s, "x", 1, 0)));
	printf("write of nothing: %s; ", e(write(s, "x", 0)));
	printf("recv not waiting: %s; ", e(recv(s, b, 1, MSG_DONTWAIT)));
	fcntl(s, F_SETFL, O_NONBLOCK | O_RDWR);
	printf("flags then: %x; read: %s; ", fcntl(s, F_GETFL), e(read(s, b, 1)));
	printf("shutdown to read: %s; to write: %s; both: %s; ", e(shutdown(s, 0)), e(shutdown(s, 1)), e(shutdown(s, 2)));
	printf("name after all that: ");
	len = sizeof b; memset(b, 0x55, sizeof b); r = getsockname(s, (void *)b, &len);
	printf("%s, port %d; ", e(r), b[2] << 8 | b[3]);
	printf("lseek: %s; ftruncate: %s; fsync: %s; close: %s; close again: %s\n", e(lseek(s, 0, 0)), e(ftruncate(s, 0)), e(fsync(s)), e(close(s)), e(close(s)));
}
int main(void) { setvbuf(stdout, NULL, _IONBF, 0); signal(SIGPIPE, SIG_IGN); one(AF_INET); one(AF_INET6); return 0; }
