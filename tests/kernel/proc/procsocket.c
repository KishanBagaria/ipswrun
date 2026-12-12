// AF_UNIX socket_fdinfo via a descriptor and a fileport, including the two
// opaque peer identities. Use a private path and compare addresses in place.
#include "socketinfo.h"

static void pair(int kind) {
	int f[2], on = 1, room = 5678;
	if (socketpair(AF_UNIX, kind, 0, f)) exit(3);
	struct record a = get(3, f[0]), b = get(3, f[1]);
	describe("pair", a);
	printf("linked %d unnamed %d short %d null %d\n",
	    a.peer == b.socket && b.peer == a.socket && a.peerpcb == b.pcb && b.peerpcb == a.pcb,
	    !a.name[0] && !a.other[0], query(3, f[0], &a, sizeof a - 1), query(3, f[0], NULL, sizeof a));
	char c;
	if (write(f[0], "x", 1) != 1 || read(f[1], &c, 1) != 1 ||
	    fcntl(f[0], F_SETFL, O_NONBLOCK) || fcntl(f[0], F_SETFD, FD_CLOEXEC) ||
	    setsockopt(f[0], SOL_SOCKET, SO_REUSEADDR, &on, 4) ||
	    setsockopt(f[0], SOL_SOCKET, SO_REUSEPORT, &on, 4) ||
	    setsockopt(f[0], SOL_SOCKET, SO_RCVBUF, &room, 4)) exit(4);
	mach_port_t port;
	if (fileport_makeport(f[0], &port)) exit(5);
	describe("descriptor", get(3, f[0]));
	describe("fileport", get(6, port));
	if (shutdown(f[0], SHUT_WR) || close(f[0])) exit(6);
	struct record after = get(6, port);
	describe("after close", after);
	printf("same %d short %d null %d\n", after.socket == a.socket && after.pcb == a.pcb,
	    query(6, port, &a, sizeof a - 1), query(6, port, NULL, sizeof a));
	mach_port_deallocate(mach_task_self(), port);
	close(f[1]);
}

int main(void) {
	pair(SOCK_STREAM);
	pair(SOCK_DGRAM);
	struct sockaddr_un addr = {.sun_family = AF_UNIX};
	char dir[104];
	const char *tmp = getenv("TMPDIR");
	if (snprintf(dir, sizeof dir, "%s/ps.XXXXXX", tmp ? tmp : "/tmp") >= sizeof dir || !mkdtemp(dir)) return 7;
	if (snprintf(addr.sun_path, sizeof addr.sun_path, "%s/s", dir) >= sizeof addr.sun_path) return 8;
	addr.sun_len = SUN_LEN(&addr);
	int server = socket(AF_UNIX, SOCK_STREAM, 0), client = socket(AF_UNIX, SOCK_STREAM, 0);
	describe("new", get(3, server));
	if (bind(server, (struct sockaddr *)&addr, addr.sun_len) || listen(server, 3) ||
	    connect(client, (struct sockaddr *)&addr, addr.sun_len)) return 9;
	struct record s = get(3, server);
	describe("listening", s);
	int accepted = accept(server, NULL, NULL);
	struct record a = get(3, accepted), b = get(3, client);
	printf("paths %d linked %d queue after accept %d\n",
	    !memcmp(s.name, &addr, addr.sun_len) && !memcmp(a.name, &addr, addr.sun_len) &&
	    !memcmp(b.other, &addr, addr.sun_len) && !a.other[0] && !b.name[0],
	    a.peer == b.socket && b.peer == a.socket, get(3, server).queue);
	close(client);
	close(accepted);
	close(server);
	return unlink(addr.sun_path) || rmdir(dir);
}
