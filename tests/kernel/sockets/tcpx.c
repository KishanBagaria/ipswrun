// connectx copyout order, source binding and initial data on loopback.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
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

int main(void) {
	for (int type = SOCK_STREAM; type <= SOCK_DGRAM; type++)
		for (int mode = 0; mode < 30; mode++) {
			if (mode >= 28 && type != SOCK_STREAM) continue;
			run(AF_INET, type, mode);
			if (mode <= 5 || mode == 17) run(AF_INET6, type, mode);
		}
	return 0;
}
