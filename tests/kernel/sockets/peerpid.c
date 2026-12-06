// LOCAL_PEERPID and LOCAL_PEEREPID of local sockets: the process that last used the socket
// connected to (as measured on macOS 27.2.1).
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <stdlib.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
static pid_t me, kid;
static void pid(const char *what, int s, int opt) {
	pid_t v = -1; socklen_t n = sizeof v; errno = 0;
	int r = getsockopt(s, SOL_LOCAL, opt, &v, &n);
	printf("%s, option %d: %d errno %d, %u bytes, %s\n", what, opt, r, r ? errno : 0, n, r ? "-" : v == me ? "the parent" : v == kid ? "the child" : v == 0 ? "0" : "another");
}
static void room(int s, int room) {
	unsigned char b[8]; memset(b, 0xee, 8); socklen_t n = room; errno = 0;
	int r = getsockopt(s, SOL_LOCAL, LOCAL_PEERPID, b, &n);
	printf("room %d: %d errno %d, %u bytes, then %02x\n", room, r, r ? errno : 0, n, b[n < 8 ? n : 7]);
}
static void pair(const char *name, int kind, int what) {
	int p[2], g[2]; char c = 'y';
	socketpair(AF_UNIX, kind, 0, p); pipe(g); int back[2]; pipe(back);
	if (what == 2) write(p[0], &c, 1);
	fflush(stdout);
	if ((kid = fork()) == 0) {
		char x = 'x'; struct pollfd f = {p[1], POLLOUT};
		switch (what) { case 1: write(p[1], &x, 1); break; case 2: read(p[1], &x, 1); break; case 3: poll(&f, 1, 0); break; case 4: { int v; socklen_t n = 4; getsockopt(p[1], SOL_SOCKET, SO_TYPE, &v, &n); } }
		write(back[1], &x, 1); read(g[0], &x, 1); _exit(0); }
	read(back[0], &c, 1);
	char w[80]; snprintf(w, sizeof w, "%s the child %s", name, what == 0 ? "left alone" : what == 1 ? "wrote to" : what == 2 ? "read from" : what == 3 ? "polled" : "asked the kind of");
	pid(w, p[0], LOCAL_PEERPID);
	if (what == 1) pid(w, p[0], LOCAL_PEEREPID);
	write(g[1], &c, 1); int st; wait(&st);
	if (what == 1) { snprintf(w, sizeof w, "%s the child wrote to and is gone", name); pid(w, p[0], LOCAL_PEERPID); }
	close(p[0]); close(p[1]); close(g[0]); close(g[1]); close(back[0]); close(back[1]);
}
int main(void) {
	me = getpid();
	for (int what = 0; what <= 4; what++) pair("a pair's end", SOCK_STREAM, what);
	pair("a datagram pair's end", SOCK_DGRAM, 0);
	pair("a datagram pair's end", SOCK_DGRAM, 1);
	char path[104]; snprintf(path, sizeof path, "%s/pp.%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	struct sockaddr_un a = {sizeof a, AF_UNIX}; strlcpy(a.sun_path, path, sizeof a.sun_path);
	int l = socket(AF_UNIX, SOCK_STREAM, 0);
	pid("fresh", l, LOCAL_PEERPID);
	bind(l, (void *)&a, sizeof a); listen(l, 5);
	pid("listening", l, LOCAL_PEERPID);
	int g[2], back[2]; pipe(g); pipe(back); char c = 0;
	fflush(stdout);
	if ((kid = fork()) == 0) {
		me = getppid(); kid = getpid();
		int s = socket(AF_UNIX, SOCK_STREAM, 0);
		connect(s, (void *)&a, sizeof a);
		pid("in the child: connected, not yet accepted", s, LOCAL_PEERPID); fflush(stdout);
		write(back[1], &c, 1); read(g[0], &c, 1);
		pid("in the child: connected and accepted", s, LOCAL_PEERPID); fflush(stdout);
		write(back[1], &c, 1); read(g[0], &c, 1); _exit(0);
	}
	read(back[0], &c, 1);
	int s = accept(l, NULL, NULL);
	pid("accepted", s, LOCAL_PEERPID);
	pid("accepted", s, LOCAL_PEEREPID);
	room(s, 8); room(s, 3); room(s, 0);
	write(g[1], &c, 1); read(back[0], &c, 1);
	write(g[1], &c, 1); int st; wait(&st);
	pid("accepted, the child gone", s, LOCAL_PEERPID);
	int d = socket(AF_UNIX, SOCK_DGRAM, 0);
	pid("a datagram socket", d, LOCAL_PEERPID);
	int d2 = socket(AF_UNIX, SOCK_DGRAM, 0); unlink(path); bind(d2, (void *)&a, sizeof a); connect(d, (void *)&a, sizeof a);
	pid("a datagram socket connected to another", d, LOCAL_PEERPID);
	pid("the one it is connected to", d2, LOCAL_PEERPID);
	unlink(path);
	return 0;
}
