// LOCAL_PEERCRED of local sockets: who the other end was when the two were connected (as
// measured on macOS 27.2.1).
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/ucred.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <netinet/in.h>
static void cred(const char *what, int s, int level, int room) {
	unsigned char b[128]; memset(b, 0xee, sizeof b);
	socklen_t n = room; errno = 0;
	int r = getsockopt(s, level, LOCAL_PEERCRED, room < 0 ? NULL : b, &n);
	printf("%s (level %d, room %d): %d errno %d, %u bytes", what, level, room, r, r ? errno : 0, n);
	if (r == 0 && n >= sizeof(struct xucred)) {
		struct xucred x; memcpy(&x, b, sizeof x);
		gid_t g[16]; int ng = getgroups(16, g), same = ng == x.cr_ngroups;
		for (int i = 0; same && i < ng; i++) same = g[i] == x.cr_groups[i];
		int zero = 1; for (int i = x.cr_ngroups; i < 16; i++) zero &= x.cr_groups[i] == 0;
		printf(": version %u, uid %s, %s, the rest %s, pad %02x%02x", x.cr_version, x.cr_uid == geteuid() ? "mine" : x.cr_uid == 0 ? "root" : "other", same ? "my groups" : "other groups", zero ? "zeros" : "not zeros", b[10], b[11]);
		if (!same) { printf(" [%d:", x.cr_ngroups); for (int i = 0; i < x.cr_ngroups && i < 16; i++) printf(" %u", x.cr_groups[i]); printf("]"); }
	} else if (r == 0) { printf(":"); for (unsigned i = 0; i < n && i < 4; i++) printf(" %02x", b[i]); printf(", then %02x%02x", b[n], b[n + 1]); }
	printf("\n");
}
int main(void) {
	char path[104]; snprintf(path, sizeof path, "%s/pc.%d", getuid() && getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	struct sockaddr_un a = {sizeof a, AF_UNIX}; strlcpy(a.sun_path, path, sizeof a.sun_path);
	int l = socket(AF_UNIX, SOCK_STREAM, 0);
	cred("fresh", l, SOL_LOCAL, 76);
	bind(l, (void *)&a, sizeof a);
	cred("bound", l, SOL_LOCAL, 76);
	listen(l, 5);
	chmod(path, 0777);
	cred("listening", l, SOL_LOCAL, 76);
	int c = socket(AF_UNIX, SOCK_STREAM, 0);
	printf("connect %d\n", connect(c, (void *)&a, sizeof a));
	cred("connected, not yet accepted", c, SOL_LOCAL, 76);
	int s = accept(l, NULL, NULL);
	cred("connected", c, SOL_LOCAL, 76);
	cred("accepted", s, SOL_LOCAL, 76);
	cred("accepted", s, SOL_LOCAL, 100);
	cred("accepted", s, SOL_LOCAL, 75);
	cred("accepted", s, SOL_LOCAL, 4);
	cred("accepted", s, SOL_LOCAL, 0);
	cred("accepted", s, SOL_LOCAL, -1);
	cred("accepted", s, IPPROTO_TCP, 76);
	cred("accepted", s, 12345, 76);
	close(c);
	cred("accepted, the other closed", s, SOL_LOCAL, 76);
	int p[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, p);
	cred("one of a pair", p[0], SOL_LOCAL, 76);
	cred("the other", p[1], SOL_LOCAL, 76);
	int dp[2]; socketpair(AF_UNIX, SOCK_DGRAM, 0, dp);
	cred("one of a datagram pair", dp[0], SOL_LOCAL, 76);
	int d = socket(AF_UNIX, SOCK_DGRAM, 0);
	cred("a datagram socket", d, SOL_LOCAL, 76);
	unlink(path);
	return 0;
}
