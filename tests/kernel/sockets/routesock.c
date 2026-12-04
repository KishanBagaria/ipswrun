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
// Routes asked for by a message written to a routing socket, as configd asks when it starts,
// and who is told what of it: the loopback's net, which a Mac that runs has, and the one for
// what is sent to many on the local net by the loopback, which it has not until asked. Only
// what is told of these is shown of what a socket has: a Mac's kernel tells of much else.
static void heard(const char *who, int fd, const unsigned char *to) {
	for (;;) {
		struct pollfd p = {fd, POLLIN, 0};
		if (poll(&p, 1, 300) <= 0) {
			printf("%s: no more\n", who);
			return;
		}
		unsigned char b[2048];
		ssize_t n = read(fd, b, sizeof b);
		if (n < 100 || memcmp(b + 92, to, 8) || (b[3] != 1 && b[3] != 2) || !(b[9] & 1))
			continue;
		int pid;
		memcpy(&pid, b + 16, 4);
		printf("%s: %zd bytes, written by %s:", who, n, pid == getpid() ? "this process" : pid ? "another" : "nobody");
		for (ssize_t i = 0; i < n; i++)
			if (i < 16 || i >= 20)
				printf("%s%02x", i % 4 ? "" : " ", b[i]);
		printf("\n");
	}
}
static void ask(const char *what, unsigned char *m, size_t size, int family) {
	const char *of = family == 17 ? "the routing family's" : family ? "the Internet's" : "every family's";
	int w = socket(PF_ROUTE, SOCK_RAW, family), o0 = socket(PF_ROUTE, SOCK_RAW, 0), o2 = socket(PF_ROUTE, SOCK_RAW, 2), o17 = socket(PF_ROUTE, SOCK_RAW, 17);
	errno = 0;
	ssize_t n = write(w, m, size);
	printf("%s by a socket of %s: %zd errno %d\n", what, of, n, errno);
	heard(" the writer", w, m + 92), heard(" another, of every family's", o0, m + 92), heard(" another, of the Internet's", o2, m + 92), heard(" another, of the routing family's", o17, m + 92);
	close(w), close(o0), close(o2), close(o17);
}
static void route_again(void) {
	unsigned char m[176] = {176, 0, 5, 1, 0, 0, 0, 0, 1, 9, 0, 0, 0x37};
	m[20] = 1; // the number the writer gives it
	unsigned char to[] = {16, 2, 0, 0, 127}, by[] = {16, 2, 0, 0, 127, 0, 0, 1}, mask[] = {16, 2, 0, 0, 255}, on[] = {20, 18, 0, 0, 0, 3, 0, 0, 'l', 'o', '0'};
	memcpy(m + 92, to, sizeof to), memcpy(m + 108, by, sizeof by), memcpy(m + 124, mask, sizeof mask), memcpy(m + 140, on, sizeof on), memcpy(m + 160, by, sizeof by);
	ask("the loopback's net asked to be added", m, sizeof m, 17), ask("the loopback's net asked to be added", m, sizeof m, 0), ask("the loopback's net asked to be added", m, sizeof m, 2);
	unsigned char many[164] = {164, 0, 5, 1, 0, 0, 0, 0, 1, 9, 0, 0, 0x17};
	many[20] = 1;
	unsigned char all[] = {16, 2, 0, 0, 224}, link[] = {20, 18, 1}, most[] = {16, 2, 0, 0, 255, 255, 255};
	memcpy(many + 92, all, sizeof all), memcpy(many + 108, link, sizeof link), memcpy(many + 128, most, sizeof most), memcpy(many + 144, link, sizeof link);
	ask("the route for what is sent to many asked to be added", many, sizeof many, 0);
}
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
	route_again();
	return 0;
}
