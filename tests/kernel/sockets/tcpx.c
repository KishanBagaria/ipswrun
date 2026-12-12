// connectx copyout order, source binding and initial data on loopback.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/un.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

static int result(int n) { return n < 0 ? -errno : n; }

static void run(int af, int type, int mode) {
	int s = socket(af, type, 0), t = socket(af, type, 0);
	struct sockaddr_in v4 = {.sin_len = sizeof v4, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	struct sockaddr_in6 v6 = {.sin6_len = sizeof v6, .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
	struct sockaddr *dst = af == AF_INET ? (void *)&v4 : (void *)&v6;
	socklen_t n = dst->sa_len;
	struct sockaddr_storage src = {0}, peer;
	__builtin_memcpy(&src, dst, n);
	if (bind(t, dst, n) || getsockname(t, dst, &n) || (type == SOCK_STREAM && listen(t, 2))) {
		perror("server");
		return;
	}
	sa_endpoints_t ep = {.sae_dstaddr = dst, .sae_dstaddrlen = n};
	struct iovec data[] = {{"ab", 2}, {"cd", 2}}, *iov = data;
	size_t len = 99, *out = &len;
	sae_connid_t cid = 77, *id = &cid;
	int cnt = 2, flags = 0;
	if (mode != 0 && mode != 28) fcntl(s, F_SETFL, O_NONBLOCK);
	switch (mode) {
	case 2: iov = NULL; break;
	case 3: ep.sae_srcaddr = (void *)&src; ep.sae_srcaddrlen = n; break;
	case 4: ep.sae_srcif = 1; break;
	case 5: ep.sae_srcif = -1; break;
	case 6: flags = CONNECT_DATA_IDEMPOTENT; break;
	case 7: flags = CONNECT_RESUME_ON_READ_WRITE; break;
	case 8: ep.sae_dstaddr = NULL; break;
	case 9: ep.sae_dstaddrlen = 1; break;
	case 10: ep.sae_srcaddr = (void *)&src; break;
	case 11: cnt = 0; break;
	case 12: out = NULL; break;
	case 13: iov = (void *)1; break;
	case 14: data[0].iov_base = (void *)1; break;
	case 15: out = (void *)1; break;
	case 16: id = (void *)1; break;
	case 17: dst->sa_family = AF_UNSPEC; break;
	case 18: flags = 0x4000; break;
	case 20: cnt = 1025; break;
	case 21: ep.sae_dstaddr = (void *)1; break;
	case 22: ep.sae_dstaddrlen = 256; break;
	case 23: data[0].iov_len = (size_t)-1; break;
	case 24: ep.sae_dstaddrlen = 0; break;
	case 25: if (type == SOCK_STREAM) listen(s, 1); else connect(s, dst, n); break;
	case 26: flags = CONNECT_DATA_AUTHENTICATED; break;
	case 27: if (type == SOCK_DGRAM) data[0].iov_len = 65536; else ep.sae_dstaddrlen = 2; break;
	case 28:
	case 29: close(t); t = -1; break;
	case 19: data[0].iov_len = data[1].iov_len = 0; break;
	}
	int r = result(connectx(s, &ep, mode == 18 ? 42 : 0, flags, iov, cnt, out, id));
	if (mode == 29) {
		struct pollfd completion = {s, POLLOUT, 0};
		poll(&completion, 1, 1000);
	}
	struct pollfd p = {t, POLLIN, 0};
	int ready = t >= 0 && poll(&p, 1, 20) == 1;
	int fd = ready && type == SOCK_STREAM ? accept(t, NULL, NULL) : t;
	char buf[8] = {0};
	int got = ready ? result(recv(fd, buf, sizeof buf, MSG_DONTWAIT)) : 0;
	n = sizeof peer;
	struct sockaddr_in6 own = {0};
	socklen_t ownlen = sizeof own;
	int port = getsockname(s, (void *)&own, &ownlen) == 0 && own.sin6_port != 0;
	int joined = result(getpeername(s, (void *)&peer, &n));
	printf("%d/%d/%d r%d n%zu c%u port%d peer%d ready%d got%d%s\n", af, type, mode, r, len, cid, port, joined, ready, got, buf);
	if (fd != t) close(fd);
	if (t >= 0) close(t);
	close(s);
}

// soconnectxlocked checks connection state before pru_connectx_notsupp.
// A local datagram socket loses only its outgoing association.
enum { systemDomain = 32, eventProtocol = 1, controlProtocol = 2 };
struct filter { uint32_t vendor, class, subclass; };

static int peer(int fd) {
	struct sockaddr_storage name;
	socklen_t n = sizeof name;
	return result(getpeername(fd, (void *)&name, &n));
}

static void other(int af, int type, int protocol, int pair, int mode) {
	int fd[2] = {-1, -1};
	if (pair) {
		if (socketpair(af, type, protocol, fd)) exit(2);
	} else if ((fd[0] = socket(af, type, protocol)) < 0) exit(3);
	if (af == systemDomain && protocol == eventProtocol) {
		struct filter none = {1, 0x7fff, 0x7fff};
		if (ioctl(fd[0], _IOW('e', 2, struct filter), &none)) exit(4);
	}
	struct sockaddr_un local = {.sun_family = AF_UNIX, .sun_len = sizeof local};
	struct sockaddr_in v4 = {.sin_len = sizeof v4, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	struct sockaddr_in6 v6 = {.sin6_len = sizeof v6, .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
	struct sockaddr system = {.sa_len = sizeof system, .sa_family = systemDomain};
	struct sockaddr *dst = af == AF_UNIX ? (void *)&local : af == AF_INET ? (void *)&v4 :
	    af == AF_INET6 ? (void *)&v6 : (void *)&system;
	sa_endpoints_t ep = {.sae_dstaddr = dst, .sae_dstaddrlen = dst->sa_len};
	struct iovec data = {"ab", 2};
	size_t len = 99;
	sae_connid_t cid = 77;
	if (mode == 2) ep.sae_srcif = UINT32_MAX;
	if (mode == 3) ep.sae_dstaddrlen = 1;
	if (mode == 4 && shutdown(fd[0], SHUT_RDWR)) exit(5);
	if (mode == 5) {
		close(fd[1]);
		fd[1] = -1;
	}
	int before = peer(fd[0]);
	int r = result(connectx(fd[0], &ep, 0, 0, mode ? &data : NULL, mode ? 1 : 0, &len, &cid));
	printf("other %d/%d/%d pair%d mode%d r%d n%zu c%u peer%d to%d", af, type, protocol,
	    pair, mode, r, len, cid, before, peer(fd[0]));
	if (fd[1] >= 0) {
		char b;
		printf(" reverse%d recv%d", peer(fd[1]), result(recv(fd[1], &b, 1, MSG_DONTWAIT)));
		close(fd[1]);
	}
	putchar('\n');
	close(fd[0]);
}

// SYSPROTO_CONTROL requires a connection even for datagrams. Use netsrc
// only for the connection state, without sending it a query.
static void control(int bound) {
	struct ctl_info { unsigned id; char name[96]; } info = {.name = "com.apple.netsrc"};
	struct sockaddr_ctl {
		unsigned char len, family;
		unsigned short system;
		unsigned id, unit, reserved[5];
	} dst = {sizeof dst, systemDomain, controlProtocol};
	int fd = socket(systemDomain, SOCK_DGRAM, controlProtocol);
	if (fd < 0 || ioctl(fd, _IOWR('N', 3, struct ctl_info), &info)) exit(11);
	dst.id = info.id;
	struct sockaddr *addr = (void *)&dst;
	// The controller reserves a unit before bind reports EINVAL.
	int setup = result(bound ? bind(fd, addr, sizeof dst) : connect(fd, addr, sizeof dst));
	if (setup != (bound ? -EINVAL : 0)) exit(12);
	sa_endpoints_t ep = {.sae_dstaddr = addr, .sae_dstaddrlen = sizeof dst};
	size_t len = 99;
	sae_connid_t cid = 77;
	int r = result(connectx(fd, &ep, 0, 0, NULL, 0, &len, &cid));
	printf("control bound%d r%d n%zu c%u peer%d\n", bound, r, len, cid, peer(fd));
	close(fd);
}

static void local_listener(void) {
	char dir[96];
	const char *tmp = getenv("TMPDIR");
	struct sockaddr_un name = {.sun_family = AF_UNIX, .sun_len = sizeof name};
	if (snprintf(dir, sizeof dir, "%s/cx.XXXXXX", tmp ? tmp : "/tmp") >= sizeof dir || !mkdtemp(dir)) exit(6);
	if (snprintf(name.sun_path, sizeof name.sun_path, "%s/s", dir) >= sizeof name.sun_path) exit(7);
	struct sockaddr *addr = (void *)&name;
	int server = socket(AF_UNIX, SOCK_STREAM, 0), client = socket(AF_UNIX, SOCK_STREAM, 0);
	if (bind(server, addr, sizeof name) || listen(server, 2) || connect(client, addr, sizeof name)) exit(8);
	int accepted = accept(server, NULL, NULL);
	if (accepted < 0) exit(9);
	sa_endpoints_t ep = {.sae_dstaddr = addr, .sae_dstaddrlen = sizeof name};
	int ends[] = {server, client, accepted};
	for (unsigned i = 0; i < 3; i++) {
		size_t len = 99;
		sae_connid_t cid = 77;
		int r = result(connectx(ends[i], &ep, 0, 0, NULL, 0, &len, &cid));
		printf("local stream %u r%d n%zu c%u peer%d\n", i, r, len, cid, peer(ends[i]));
	}
	close(accepted);
	close(client);
	close(server);
	if (unlink(name.sun_path) || rmdir(dir)) exit(10);
}

int main(void) {
	control(0);
	control(1);
	local_listener();
	other(AF_UNIX, SOCK_STREAM, 0, 1, 4);
	other(AF_UNIX, SOCK_STREAM, 0, 1, 5);
	for (int mode = 0; mode <= 3; mode++) {
		for (int pair = 0; pair <= 1; pair++) {
			other(AF_UNIX, SOCK_STREAM, 0, pair, mode);
			other(AF_UNIX, SOCK_DGRAM, 0, pair, mode);
		}
		other(AF_INET, SOCK_DGRAM, IPPROTO_ICMP, 0, mode);
		other(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6, 0, mode);
		other(systemDomain, SOCK_RAW, eventProtocol, 0, mode);
		other(systemDomain, SOCK_DGRAM, controlProtocol, 0, mode);
	}
	for (int type = SOCK_STREAM; type <= SOCK_DGRAM; type++)
		for (int mode = 0; mode < 30; mode++) {
			if (mode >= 28 && type != SOCK_STREAM) continue;
			run(AF_INET, type, mode);
			if (mode <= 5 || mode == 17) run(AF_INET6, type, mode);
		}
	return 0;
}
