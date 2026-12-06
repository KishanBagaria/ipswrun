// LOCAL_PEERTOKEN of local sockets: the audit token of the process that last used the socket
// connected to (as measured on macOS 27.2.1).
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <mach/mach.h>
static audit_token_t mine;
static void token(const char *what, int s, int room) {
	unsigned char b[40]; memset(b, 0xee, sizeof b); socklen_t n = room; errno = 0;
	int r = getsockopt(s, SOL_LOCAL, LOCAL_PEERTOKEN, b, &n);
	printf("%s (room %d): %d errno %d, %u bytes", what, room, r, r ? errno : 0, n);
	if (r == 0) printf(", %s, then %02x", n && memcmp(b, &mine, n) == 0 ? "mine" : n ? "another's" : "nothing", b[n]);
	printf("\n");
}
int main(void) {
	mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
	task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&mine, &count);
	int p[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, p);
	token("one of a pair", p[0], 32);
	token("one of a pair", p[0], 40);
	token("one of a pair", p[0], 31);
	token("one of a pair", p[0], 0);
	int g[2], back[2]; pipe(g); pipe(back); char c = 0;
	fflush(stdout);
	if (fork() == 0) { write(p[1], &c, 1); write(back[1], &c, 1); read(g[0], &c, 1); _exit(0); }
	read(back[0], &c, 1);
	token("one of a pair the child wrote to", p[0], 32);
	write(g[1], &c, 1); int st; wait(&st);
	token("one of a pair the child wrote to and is gone", p[0], 32);
	close(p[1]);
	token("one of a pair, the other closed", p[0], 32);
	token("a fresh socket", socket(AF_UNIX, SOCK_STREAM, 0), 32);
	int d[2]; socketpair(AF_UNIX, SOCK_DGRAM, 0, d);
	token("one of a datagram pair", d[0], 32);
	token("a datagram socket", socket(AF_UNIX, SOCK_DGRAM, 0), 32);
	return 0;
}
