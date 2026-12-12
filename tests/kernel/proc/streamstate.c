// Distinguish receive flush, peer shutdown and disconnect in socket_fdinfo.
#include "socketinfo.h"

#include <signal.h>
#define result(call) ((call) < 0 ? errno : 0)
static void flush(int kind, int resize) {
	int f[2], size = 4321;
	if (socketpair(AF_UNIX, kind, 0, f)) exit(13);
	if (resize && setsockopt(f[0], SOL_SOCKET, SO_RCVBUF, &size, sizeof size)) exit(14);
	if (shutdown(f[0], SHUT_RD)) exit(15);
	describe("flush", get(3, f[0]));
	for (int i = 0; i < 2; i++) {
		int high = -1, low = -1;
		socklen_t n = sizeof high;
		if (getsockopt(f[0], SOL_SOCKET, SO_RCVBUF, &high, &n) ||
		    getsockopt(f[0], SOL_SOCKET, SO_RCVLOWAT, &low, &n)) exit(16);
		printf("read limits %d %d\n", high, low);
		if (i == 0) {
			if (setsockopt(f[0], SOL_SOCKET, SO_RCVBUF, &size, sizeof size)) exit(17);
			describe("resized", get(3, f[0]));
		}
	}
	close(f[0]);
	close(f[1]);
}

int main(void) {
	flush(SOCK_STREAM, 0);
	flush(SOCK_DGRAM, 0);
	flush(SOCK_DGRAM, 1);
	signal(SIGPIPE, SIG_IGN);
	for (int how = 0; how <= 2; how++) {
		int f[2];
		int size = 5678;
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, f) ||
		    setsockopt(f[0], SOL_SOCKET, SO_RCVBUF, &size, sizeof size) || shutdown(f[0], how)) return 3;
		describe("shutdown", get(3, f[0]));
		describe("peer", get(3, f[1]));
		close(f[1]);
		describe("alone", get(3, f[0]));
		printf("bad write %d\n", result(write(f[0], (void *)1, 1)));
		close(f[0]);
	}
	struct sockaddr_un addr = {.sun_family = AF_UNIX};
	char dir[104];
	const char *tmp = getenv("TMPDIR");
	if (snprintf(dir, sizeof dir, "%s/st.XXXXXX", tmp ? tmp : "/tmp") >= sizeof dir || !mkdtemp(dir)) return 7;
	if (snprintf(addr.sun_path, sizeof addr.sun_path, "%s/s", dir) >= sizeof addr.sun_path) return 8;
	addr.sun_len = SUN_LEN(&addr);
	struct sockaddr *sa = (struct sockaddr *)&addr;
	int f[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, f)) return 9;
	printf("listen %d ", result(listen(f[0], 1)));
	printf("bind %d ", result(bind(f[0], sa, addr.sun_len)));
	printf("linked %d\n", !memcmp(get(3, f[1]).other, sa, addr.sun_len));
	struct iovec iov = {"x", 1};
	struct msghdr msg = {.msg_name = sa, .msg_namelen = addr.sun_len, .msg_iov = &iov, .msg_iovlen = 1};
	printf("named send %d\n", result(sendmsg(f[0], &msg, 0)));
	char c;
	printf("read %zd\n", recv(f[1], &c, 1, MSG_DONTWAIT));
	printf("sendto %d ", result(sendto(f[0], "y", 1, 0, sa, addr.sun_len)));
	printf("read %zd ", recv(f[1], &c, 1, MSG_DONTWAIT));
	printf("short %d ", result(sendto(f[0], "y", 1, 0, sa, 1)));
	printf("long %d ", result(sendto(f[0], "y", 1, 0, sa, 256)));
	printf("fault %d\n", result(sendto(f[0], "y", 1, 0, (void *)1, 2)));
	close(f[1]);
	printf("listen after close %d\n", result(listen(f[0], 1)));
	describe("listening again", get(3, f[0]));
	close(f[0]);
	unlink(addr.sun_path);
	int server = socket(AF_UNIX, SOCK_STREAM, 0), client = socket(AF_UNIX, SOCK_STREAM, 0);
	if (bind(server, sa, addr.sun_len) || listen(server, 3) || connect(client, sa, addr.sun_len)) return 10;
	int accepted = accept(server, NULL, NULL);
	addr.sun_path[strlen(addr.sun_path)-1] = 'a';
	printf("accepted bind %d ", result(bind(accepted, sa, addr.sun_len)));
	printf("linked %d\n", !memcmp(get(3, client).other, sa, addr.sun_len));
	unlink(addr.sun_path);
	addr.sun_path[strlen(addr.sun_path)-1] = 's';
	if (shutdown(client, SHUT_RDWR)) return 11;
	printf("shutdown connect %d\n", result(connect(client, sa, addr.sun_len)));
	close(accepted);
	printf("closed connect %d\n", result(connect(client, sa, addr.sun_len)));
	describe("after connect", get(3, client));
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, f)) return 12;
	close(f[0]);
	printf("pair reconnect %d\n", result(connect(f[1], sa, addr.sun_len)));
	close(f[1]);
	close(client);
	close(server);
	return unlink(addr.sun_path) || rmdir(dir);
}
