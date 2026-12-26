// Closing an fd in use while the kernel waits for socket I/O. The same
// file description may still be accessible through a different descriptor.
#include "../proc/socketinfo.h"
#include <arpa/inet.h>
#include <mach-o/dyld.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <errno.h>
#include <poll.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

struct msghdr_x { struct msghdr h; size_t len; };
ssize_t recvmsg_x(int, const struct msghdr_x *, unsigned, int);

enum { local, pair, udp4, udp6, tcp4, tcp6, listener };
static const char *names[] = {"unix-d", "unix-s", "udp4", "udp6", "tcp4", "tcp6", "accept"};
enum { simple, vector, from, message, list, accepting, waitall, oversized, sending, writing, control, transfer };
static const char *methods[] = {"read", "readv", "from", "msg", "list", "accept",
	"waitall", "oversized", "send", "write", "control"};
enum { last, active, idle };
static int fd, peer, method, result, cmsg[4];
static _Atomic int started;
static int input;
static off_t *sent;

static void *worker(void *arg) {
	static char large[8 << 20];
	char b[8] = {0};
	struct iovec v = {b, sizeof b};
	struct msghdr_x msg = {{.msg_iov = &v, .msg_iovlen = 1}, 0};
	started = 1;
	int n;
	switch (method) {
	case simple: n = read(fd, b, sizeof b); break;
	case vector: n = readv(fd, &v, 1); break;
	case from: n = recvfrom(fd, b, sizeof b, 0, NULL, NULL); break;
	case message: n = recvmsg(fd, &msg.h, 0); break;
	case list: n = recvmsg_x(fd, &msg, 1, 0); break;
	case accepting: n = accept(fd, NULL, NULL); break;
	case waitall: n = recv(fd, b, sizeof b, MSG_WAITALL); break;
	case oversized: n = recv(fd, large, sizeof large, MSG_WAITALL); break;
	case sending: n = send(fd, large, sizeof large, 0); break;
	case writing: n = write(fd, large, sizeof large); break;
	case transfer: n = sendfile(input, fd, 0, sent, NULL, 0); break;
	default:
		msg.h.msg_control = cmsg;
		msg.h.msg_controllen = sizeof cmsg;
		n = sendmsg(fd, &msg.h, 0);
		break;
	}
	result = n < 0 ? -errno : n;
	return NULL;
}

static void wait_for_io(pthread_t t, int report) {
	for (int i = 0; i < 1000; i++) {
		usleep(1000);
		if (!started) continue;
		thread_basic_info_data_t info;
		thread_extended_info_data_t more;
		mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
		if (thread_info(pthread_mach_thread_np(t), THREAD_BASIC_INFO, (thread_info_t)&info, &count)) exit(1);
		if (info.run_state != TH_STATE_WAITING) continue;
		count = THREAD_EXTENDED_INFO_COUNT;
		if (thread_info(pthread_mach_thread_np(t), THREAD_EXTENDED_INFO, (thread_info_t)&more, &count)) exit(2);
		if (report) printf(" %d/%d %d/%d", info.run_state, info.flags, more.pth_run_state, more.pth_flags);
		return;
	}
	exit(3);
}

static void setup(int kind) {
	if (kind <= pair) {
		int p[2];
		if (socketpair(AF_UNIX, kind == local ? SOCK_DGRAM : SOCK_STREAM, 0, p)) exit(4);
		fd = p[0];
		peer = p[1];
		return;
	}
	int six = kind == udp6 || kind == tcp6;
	int family = six ? AF_INET6 : AF_INET;
	int type = kind >= tcp4 ? SOCK_STREAM : SOCK_DGRAM;
	struct sockaddr_in a = {sizeof a, AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
	struct sockaddr_in6 b = {sizeof b, AF_INET6};
	b.sin6_addr = in6addr_loopback;
	void *addr = six ? (void *)&b : (void *)&a;
	socklen_t size = six ? sizeof b : sizeof a;
	fd = socket(family, type, 0);
	if (bind(fd, addr, size) || getsockname(fd, addr, &size)) exit(5);
	if (type == SOCK_STREAM && listen(fd, 1)) exit(6);
	peer = -1;
	if (kind == listener) return;
	peer = socket(family, type, 0);
	if (connect(peer, addr, size)) exit(7);
	if (type == SOCK_STREAM) {
		int accepted = accept(fd, NULL, NULL);
		if (accepted < 0) exit(8);
		close(fd);
		fd = accepted;
	}
}

static void run(int kind, int call, int mode) {
	setup(kind);
	if (call == waitall || call == oversized) {
		struct pollfd p = {fd, POLLIN, 0};
		if (write(peer, "a", 1) != 1 || poll(&p, 1, 1000) != 1) exit(16);
	}
	if (call == control) {
		// The connected socket is the sender. Both the data and the
		// control fit separately, but the complete record needs 24 bytes.
		int prev = fd, limit = 20;
		fd = peer;
		peer = prev;
		cmsg[0] = sizeof cmsg;
		cmsg[1] = kind == local ? SOL_SOCKET : kind == udp4 ? IPPROTO_IP : IPPROTO_IPV6;
		cmsg[2] = kind == local ? SCM_RIGHTS : kind == udp4 ? IP_TOS : 36;
		cmsg[3] = kind == local ? peer : 24;
		if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &limit, sizeof limit)) exit(17);
	}
	method = call;
	started = 0;
	pthread_t thread;
	int alias = mode ? dup(fd) : -1;
	if (mode && alias < 0) exit(9);
	printf("%s %s %d", names[kind], methods[call], mode);
	if (pthread_create(&thread, NULL, worker, NULL)) exit(10);
	wait_for_io(thread, 1);
	if (close(mode == idle ? alias : fd)) exit(11);
	if (mode == idle && write(peer, "a", 1) != 1) exit(12);
	if (pthread_join(thread, NULL)) exit(13);
	printf(" -> %d", result);
	if (mode && kind < tcp4) {
		struct record record;
		if (query(3, mode == active ? alias : fd, &record, sizeof record) != sizeof record) exit(18);
		printf(" drain %d", !!(record.state & 0x4000));
	}
	if (mode == active) {
		char c;
		int n = recv(alias, &c, 1, MSG_DONTWAIT);
		printf(" nowait %d", n < 0 ? -errno : n);
		n = read(alias, &c, 1);
		printf(" wait %d", n < 0 ? -errno : n);
		if (write(peer, "b", 1) != 1) exit(14);
		struct pollfd p = {alias, POLLIN, 0};
		if (poll(&p, 1, 1000) != 1) exit(15);
		n = read(alias, &c, 1);
		printf(" data %d", n < 0 ? -errno : n);
	}
	if (mode) close(mode == idle ? fd : alias);
	if (peer >= 0) close(peer);
	puts("");
}

// A process that terminates has already unwound its outstanding calls
// when it drops its descriptors. Its parent still holds the same socket.
static void child_wait(int how) {
	setup(pair);
	char self[1024];
	uint32_t size = sizeof self;
	if (_NSGetExecutablePath(self, &size)) exit(19);
	int p[2];
	if (pipe(p)) exit(20);
	pid_t child = fork();
	if (child < 0) exit(21);
	if (!child) {
		close(p[0]);
		pthread_t thread;
		method = simple;
		started = 0;
		if (pthread_create(&thread, NULL, worker, NULL)) _exit(22);
		wait_for_io(thread, 0);
		if (write(p[1], "x", 1) != 1) _exit(23);
		if (how == 0) pause();
		if (how == 1) _exit(0);
		if (fcntl(fd, F_SETFD, FD_CLOEXEC)) _exit(24);
		execl(self, self, "new", (char *)NULL);
		_exit(25);
	}
	close(p[1]);
	char b;
	if (read(p[0], &b, 1) != 1) exit(26);
	if (how == 0 && kill(child, SIGKILL)) exit(27);
	int st;
	if (waitpid(child, &st, 0) != child) exit(28);
	printf("child %d status %d drain %d\n", how, st, !!(get(3, fd).state & 0x4000));
	close(p[0]);
	close(fd);
	close(peer);
}

static void ping_wait(int six, int allow_timeout) {
	fd = six ? socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6) : socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
	struct timeval tv = {0, 75000};
	if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv)) exit(29);
	printf("icmp%d timeout %d", six ? 6 : 4, allow_timeout);
	method = simple;
	started = 0;
	pthread_t thread;
	if (pthread_create(&thread, NULL, worker, NULL)) exit(30);
	wait_for_io(thread, 1);
	if (!allow_timeout && close(fd)) exit(31);
	if (pthread_join(thread, NULL)) exit(32);
	if (allow_timeout) close(fd);
	printf(" -> %d\n", result);
}

static const char *tmpdir(void) {
	const char *tmp = getenv("TMPDIR");
	return tmp ? tmp : "/tmp";
}

static void accepted(int internet) {
	struct sockaddr_in a = {sizeof a, AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
	struct sockaddr_un u = {.sun_len = sizeof u, .sun_family = AF_UNIX};
	snprintf(u.sun_path, sizeof u.sun_path, "%s/sockclose.%d", tmpdir(), getpid());
	void *addr = internet ? (void *)&a : (void *)&u;
	socklen_t size = internet ? sizeof a : sizeof u;
	int family = internet ? AF_INET : AF_UNIX;
	fd = socket(family, SOCK_STREAM, 0);
	if (bind(fd, addr, size) || listen(fd, 1) || getsockname(fd, addr, &size)) exit(33);
	int alias = dup(fd);
	if (alias < 0) exit(34);
	method = accepting;
	started = 0;
	pthread_t thread;
	printf("listener %s", internet ? "tcp" : "unix");
	if (pthread_create(&thread, NULL, worker, NULL)) exit(35);
	wait_for_io(thread, 1);
	if (close(fd) || pthread_join(thread, NULL)) exit(36);
	peer = socket(family, SOCK_STREAM, 0);
	if (connect(peer, addr, size)) exit(37);
	// Wait for the handshake to complete. A second accept which
	// itself waits is interrupted when the listener wakes up.
	struct pollfd p = {alias, POLLIN, 0};
	if (poll(&p, 1, 1000) != 1) exit(38);
	int next = accept(alias, NULL, NULL);
	if (next < 0) exit(39);
	char b;
	int n = read(next, &b, 1);
	printf(" -> %d inherited %d\n", result, n < 0 ? -errno : n);
	close(next);
	close(peer);
	close(alias);
	if (!internet) unlink(u.sun_path);
}

static void transfers(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/sockclose.XXXXXX", tmpdir());
	input = mkstemp(path);
	enum { bytes = 4 << 20 };
	if (input < 0 || unlink(path) || ftruncate(input, bytes)) exit(40);
	size_t size = getpagesize();
	sent = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (sent == MAP_FAILED) exit(41);
	int kinds[] = {pair, tcp4, tcp6};
	for (int i = 0; i < 3; i++) for (int mode = !i; mode < 3; mode++) {
		setup(kinds[i]);
		*sent = bytes;
		struct timeval tv = {0, 75000};
		if (mode == 0 && setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv)) exit(42);
		method = transfer;
		started = 0;
		pthread_t thread;
		printf("%s sendfile %d", names[kinds[i]], mode);
		if (pthread_create(&thread, NULL, worker, NULL)) exit(43);
		wait_for_io(thread, 1);
		if (mode == 2 && mprotect(sent, size, PROT_NONE)) exit(44);
		if (mode != 0 && close(fd)) exit(45);
		if (pthread_join(thread, NULL)) exit(46);
		if (mode == 0) close(fd);
		if (mode == 2 && mprotect(sent, size, PROT_READ | PROT_WRITE)) exit(47);
		printf(" -> %d partial %d unchanged %d\n", result, *sent > 0 && *sent < bytes, *sent == bytes);
		close(peer);
	}
	munmap(sent, size);
	close(input);
}

int main(int argc, char **argv) {
	if (argc == 2) return 0;
	signal(SIGPIPE, SIG_IGN);
	alarm(30);
	for (int i = 0; i < 3; i++) child_wait(i);
	for (int kind = local; kind < listener; kind++) {
		for (int call = simple; call <= list; call++) run(kind, call, last);
		run(kind, from, active);
		run(kind, from, idle);
		if (kind == pair || kind >= tcp4) {
			run(kind, waitall, last);
			run(kind, oversized, last);
			run(kind, sending, last);
			run(kind, writing, last);
		} else {
			run(kind, control, last);
		}
	}
	run(listener, accepting, last);
	for (int i = 0; i < 2; i++) {
		ping_wait(i, 0);
		ping_wait(i, 1);
		accepted(i);
	}
	transfers();
	return 0;
}
