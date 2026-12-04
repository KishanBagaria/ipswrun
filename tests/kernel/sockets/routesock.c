// What a routing socket (PF_ROUTE) answers a program that writes no message to it: anyone opens
// one, with any protocol number, and it says of itself what is printed here. It prints the same
// natively on a Mac as under ipswrun.
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <net/route.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
static const char *e(long r) { static char b[4][64]; static int n; char *t = b[n++ % 4]; if (r < 0) snprintf(t, 64, "%s", strerror(errno)); else snprintf(t, 64, "%ld", r); return t; }
int main(void) {
	int protos[] = {0, 2, 17, 30, 255, 256, -1};
	for (int i = 0; i < 7; i++) { int s = socket(PF_ROUTE, SOCK_RAW, protos[i]); printf("raw, protocol %d: %s\n", protos[i], s < 0 ? strerror(errno) : "a socket"); if (s >= 0) close(s); }
	int s = socket(PF_ROUTE, SOCK_RAW, 17);
	struct stat st; fstat(s, &st); printf("mode %o size %lld blksize %d\n", st.st_mode, st.st_size, st.st_blksize);
	int v; socklen_t l = sizeof v;
	int opts[] = {SO_TYPE, SO_RCVBUF, SO_SNDBUF, SO_ERROR, SO_USELOOPBACK, SO_NREAD, SO_ACCEPTCONN};
	const char *on[] = {"type", "rcvbuf", "sndbuf", "error", "useloopback", "nread", "acceptconn"};
	for (int i = 0; i < 7; i++) { v = -1; l = sizeof v; int r = getsockopt(s, SOL_SOCKET, opts[i], &v, &l); printf("%s: %s %d (%d bytes)\n", on[i], r ? strerror(errno) : "ok", v, l); }
	struct sockaddr_storage ss; l = sizeof ss; memset(&ss, 0xaa, sizeof ss); int r = getsockname(s, (struct sockaddr *)&ss, &l); printf("getsockname: %s len %d\n", e(r), l);
	l = sizeof ss; r = getpeername(s, (struct sockaddr *)&ss, &l); printf("getpeername: %s len %d: %d %d\n", e(r), l, ((unsigned char *)&ss)[0], ((unsigned char *)&ss)[1]);
	struct pollfd p = {s, POLLIN | POLLOUT}; r = poll(&p, 1, 0); printf("poll: %d revents %#x\n", r, p.revents);
	fcntl(s, F_SETFL, O_NONBLOCK); char buf[2048]; printf("read with nothing there: %s\n", e(read(s, buf, sizeof buf)));
	int n = 0; printf("FIONREAD: %s %d\n", e(ioctl(s, FIONREAD, &n)), n);
	int k = kqueue(); struct kevent kv; EV_SET(&kv, s, EVFILT_READ, EV_ADD, 0, 0, 0); struct timespec z = {0, 0}; printf("kevent add: %s, ready: %d\n", e(kevent(k, &kv, 1, 0, 0, 0)), kevent(k, 0, 0, &kv, 1, &z));
	printf("write of nothing: %s; of 3 bytes: %s\n", e(write(s, buf, 0)), e(write(s, "abc", 3)));
	struct sockaddr_in a = {sizeof a, AF_INET}; printf("bind: %s; connect: %s; listen: %s\n", e(bind(s, (void *)&a, sizeof a)), e(connect(s, (void *)&a, sizeof a)), e(listen(s, 1)));
	int off = 0; printf("set useloopback 0: %s\n", e(setsockopt(s, SOL_SOCKET, SO_USELOOPBACK, &off, 4)));
	close(s);
	return 0;
}
