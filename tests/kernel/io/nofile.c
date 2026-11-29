// What the calls that are a file's say of a descriptor that is none: a pipe's two ends, a
// kqueue, and sockets of every kind (of the local domain, paired, alone, stream and datagram;
// TCP's, fresh, listening and connected; UDP's; the kernel's for control and for events). Each
// call of each on a descriptor of its own. A Mac's watch of a socket's own events
// (EVFILT_SOCK) is left out: it tells at once of what ipswrun does not keep. It prints the
// same natively on a Mac as under ipswrun.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>
static const char *e(long r) { static char t[64]; if (r < 0) snprintf(t, 64, "E%d", errno); else snprintf(t, 64, "%ld", r); return t; }
static int make(const char *k) {
	int two[2];
	if (!strcmp(k, "pairstream")) { socketpair(AF_UNIX, SOCK_STREAM, 0, two); return two[0]; }
	if (!strcmp(k, "pairdgram")) { socketpair(AF_UNIX, SOCK_DGRAM, 0, two); return two[0]; }
	if (!strcmp(k, "localfresh")) return socket(AF_UNIX, SOCK_STREAM, 0);
	if (!strcmp(k, "localdgramfresh")) return socket(AF_UNIX, SOCK_DGRAM, 0);
	if (!strcmp(k, "tcpfresh")) return socket(AF_INET, SOCK_STREAM, 0);
	if (!strcmp(k, "tcp6fresh")) return socket(AF_INET6, SOCK_STREAM, 0);
	if (!strcmp(k, "tcplisten") || !strcmp(k, "tcpconn") || !strcmp(k, "tcpacc")) {
		int l = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in a = {.sin_len = 16, .sin_family = AF_INET}; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		bind(l, (void *)&a, 16); listen(l, 4); if (!strcmp(k, "tcplisten")) return l;
		socklen_t n = 16; getsockname(l, (void *)&a, &n); int c = socket(AF_INET, SOCK_STREAM, 0); connect(c, (void *)&a, 16);
		int s = accept(l, 0, 0); return !strcmp(k, "tcpconn") ? c : s; }
	if (!strcmp(k, "control")) return socket(32, SOCK_DGRAM, 2);
	if (!strcmp(k, "events")) return socket(32, SOCK_RAW, 1);
	if (!strcmp(k, "udp")) return socket(AF_INET, SOCK_DGRAM, 0);
	if (!strcmp(k, "piperead")) { pipe(two); return two[0]; }
	if (!strcmp(k, "pipewrite")) { pipe(two); return two[1]; }
	if (!strcmp(k, "kqueue")) return kqueue();
	return -1;
}
static void one(const char *k, const char *c) {
	int s = make(k); char b[1100]; memset(b, 0x55, sizeof b);
	printf(" %s ", k);
	if (s < 0) { printf("not made E%d;", errno); return; }
	if (!strcmp(c, "writebad")) printf("%s", e(write(s, (void *)8, 4)));
	else if (!strcmp(c, "readbadnb")) { fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK); printf("%s", e(read(s, (void *)8, 4))); }
	else if (!strcmp(c, "readv0")) { struct iovec v = {b, 4}; fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK); printf("%s", e(readv(s, &v, 0))); }
	else if (!strcmp(c, "writev0")) { struct iovec v = {b, 4}; printf("%s", e(writev(s, &v, 0))); }
	else if (!strcmp(c, "getpath")) { int r = fcntl(s, F_GETPATH, b); printf("%s %s", e(r), (unsigned char)b[0] == 0x55 ? "untouched" : "said"); }
	else if (!strcmp(c, "fstatfs")) { struct statfs f; printf("%s", e(fstatfs(s, &f))); }
	else if (!strcmp(c, "namemax")) { errno = 0; printf("%s", e(fpathconf(s, _PC_NAME_MAX))); }
	else if (!strcmp(c, "pipebuf")) { errno = 0; printf("%s", e(fpathconf(s, _PC_PIPE_BUF))); }
	else if (!strcmp(c, "linkmax")) { errno = 0; printf("%s", e(fpathconf(s, _PC_LINK_MAX))); }
	else if (!strcmp(c, "fchdir")) printf("%s", e(fchdir(s)));
	else if (!strcmp(c, "fsync")) printf("%s", e(fsync(s)));
	else if (!strcmp(c, "ftruncate")) printf("%s", e(ftruncate(s, 0)));
	else if (!strcmp(c, "lseek")) printf("%s", e(lseek(s, 0, SEEK_CUR)));
	else if (!strcmp(c, "fchmod")) printf("%s", e(fchmod(s, 0600)));
	else if (!strcmp(c, "flock")) printf("%s", e(flock(s, LOCK_EX | LOCK_NB)));
	else if (!strncmp(c, "poll", 4)) { struct pollfd p = {s, strtol(c + 4, 0, 16), 0}; int r = poll(&p, 1, 0); printf("%s revents %x", e(r), p.revents & 0xffff); }
	else if (!strncmp(c, "kq", 2)) { int q = kqueue(); struct kevent ch, ev; EV_SET(&ch, s, atoi(c + 2), EV_ADD, !strcmp(c, "kq-15") ? NOTE_OOB : !strcmp(c, "kq-13") ? 0xffff : !strcmp(c, "kq-4") ? NOTE_WRITE : 0, 0, 0);
		struct timespec z = {0, 0}; int r = kevent(q, &ch, 1, &ev, 1, &z); printf("%s", e(r)); if (r == 1) printf(" filter %d flags %x fflags %x data %ld", ev.filter, ev.flags, ev.fflags, (long)ev.data); }
	printf(";");
	for (int d = 3; d < 16; d++) close(d);
}

int main(void) {
	setvbuf(stdout, 0, _IONBF, 0); signal(SIGPIPE, SIG_IGN);
	static const char *kinds[] = {"pairstream", "pairdgram", "localfresh", "localdgramfresh", "tcpfresh", "tcp6fresh", "tcplisten", "tcpconn", "tcpacc", "control", "events", "udp", "piperead", "pipewrite", "kqueue", 0};
	static const char *calls[] = {"writebad", "readbadnb", "readv0", "writev0", "getpath", "fstatfs", "namemax", "pipebuf", "linkmax", "fchdir", "fsync", "ftruncate", "lseek", "fchmod", "flock", "poll200", "poll400", "poll800", "poll1000", "pollffff", "kq-15", "kq-4", 0};
	for (int c = 0; calls[c]; c++) {
		printf("%s:", calls[c]);
		for (int k = 0; kinds[k]; k++)
			if (strcmp(calls[c], "kq-15") || strcmp(kinds[k], "control")) // what a Mac tells of a control socket there stops here
				one(kinds[k], calls[c]);
		printf("\n");
	}
	return 0;
}
