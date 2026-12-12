// AF_UNIX socket_fdinfo via a descriptor and a fileport, including the two
// opaque peer identities. Use a private path and compare addresses in place.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

extern int fileport_makeport(int, mach_port_t *);
extern int __proc_info(int, int, int, uint64_t, void *, int);

struct buffer {
	uint32_t count, high, memory, max, low;
	uint16_t flags, timeout;
};
struct record {
	uint32_t flags, status;
	int64_t offset;
	uint32_t type, guard;
	char stat[136];
	uint64_t socket, pcb;
	int kind, protocol, family;
	uint16_t options, linger, state, queue, incomplete, limit, timeout, error;
	uint32_t mark;
	struct buffer receive, send;
	int info, reserved;
	uint64_t peer, peerpcb;
	uint8_t name[255], other[255];
};
_Static_assert(sizeof(struct record) == 792, "socket_fdinfo");

static int query(int call, unsigned name, void *out, int size) {
	int n = __proc_info(call, getpid(), 3, name, out, size);
	return n < 0 ? -errno : n;
}

static struct record get(int call, unsigned name) {
	struct record r;
	memset(&r, 0xff, sizeof r);
	if (query(call, name, &r, sizeof r) != sizeof r || !r.socket || !r.pcb ||
	    r.socket == r.pcb || r.family != AF_UNIX || r.info != 3 || r.protocol ||
	    r.linger || r.incomplete || r.timeout || r.mark || r.reserved ||
	    r.type != 2 || r.guard || r.offset || memcmp(r.stat, (char[136]){0}, sizeof r.stat)) exit(2);
	return r;
}

static void describe(const char *label, struct record r) {
	printf("%s type %d flags %x/%x state %x options %x queue %u/%u error %u peer %d",
	    label, r.kind, r.flags, r.status, r.state, r.options, r.queue, r.limit, r.error, !!r.peer);
	struct buffer b[] = {r.receive, r.send};
	for (int i = 0; i < 2; i++)
		printf(" [%u %u %u %u %u %x %u]", b[i].count, b[i].high, b[i].memory,
		    b[i].max, b[i].low, b[i].flags, b[i].timeout);
	putchar('\n');
}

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
