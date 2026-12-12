// Read-only PF_ROUTE requests. Filter unrelated host notifications by
// type and sequence, and omit the live TCP traffic metrics for localhost.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int result(int n) { return n < 0 ? -errno : n; }

static int openroute(int family) {
	int s = socket(PF_ROUTE, SOCK_RAW, family);
	if (s < 0 || fcntl(s, F_SETFL, O_NONBLOCK)) exit(1);
	return s;
}

static int get(int s, int opt) {
	int v;
	socklen_t len = sizeof v;
	return getsockopt(s, SOL_SOCKET, opt, &v, &len) ? -errno : v;
}

static int set(int s, int opt, int v) {
	return result(setsockopt(s, SOL_SOCKET, opt, &v, sizeof v));
}

static int sendparts(int s, unsigned char *b, size_t n, struct sockaddr *to, int flags) {
	struct iovec v[] = {{b, n/2}, {b+n/2, n-n/2}};
	struct msghdr m = {.msg_iov = v, .msg_iovlen = 2, .msg_name = to, .msg_namelen = to ? 2 : 0};
	return result(sendmsg(s, &m, flags));
}

static void receive(int s, int seq, int shortmsg) {
	unsigned char b[512];
	for (;;) {
		struct sockaddr from = {};
		socklen_t len = sizeof from;
		int n = result(recvfrom(s, b, sizeof b, MSG_PEEK | MSG_WAITALL | MSG_DONTWAIT, &from, &len));
		if (n < 0) {
			printf(" recv %d", n);
			return;
		}
		int ours = n >= 4 && (b[3] == 4 || b[3] == 0x11) && (n == 8 || (n >= 24 && b[20] == seq && b[21] == 0xab));
		struct iovec v = {b, ours && shortmsg ? 32 : sizeof b};
		struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1};
		int r = recvmsg(s, &m, MSG_WAITALL);
		if (r < 0) exit(2);
		if (!ours) continue;
		printf(" recv %d from %d/%d read %d flags %x", n, len, from.sa_family, r, m.msg_flags);
		if (r >= 28) {
			int pid;
			memcpy(&pid, b+16, 4);
			printf(" pid %s", pid == getpid() ? "self" : !pid ? "none" : "other");
		}
		for (int i = 0; i < r; i++) {
			if ((i >= 16 && i < 20) || (i >= 60 && i < 92)) continue;
			printf("%s%02x", i % 4 ? "" : " ", b[i]);
		}
		return;
	}
}

static void requests(void) {
	int s = openroute(0), observer = openroute(AF_INET);
	unsigned char b[8193] = {};
	int sizes[] = {4, 7, 8, 91, 92, 92, 92, 108, 108, 108, 108, 108, 108, 108, 108, 108, 8193};
	for (int i = 0; i < sizeof sizes / sizeof *sizes; i++) {
		int n = sizes[i];
		b[0] = i == 4 ? 0 : n;
		b[2] = i == 5 ? 3 : 5;
		b[3] = i >= 11 && i != 12 ? 0x11 : 4; // RTM_GET_SILENT or RTM_GET
		if (i == 12 && set(s, SO_USELOOPBACK, 0)) exit(5);
		if (i == 13) {
			close(observer);
			observer = openroute(0);
		}
		if (i == 14 && set(s, SO_USELOOPBACK, 1)) exit(6);
		b[8] = i == 11 ? 4 : 0; // RTF_HOST
		b[12] = i == 6 || i == 14 ? 0 : i == 9 ? 0x11 : i == 10 ? 0x21 : 1;
		b[20] = i;
		b[21] = 0xab;
		b[92] = i == 15 ? 24 : 16;
		b[93] = AF_INET;
		b[96] = 127;
		b[99] = i == 8 ? 0 : i == 10 ? 2 : 1;
		int sent = i % 2 ? sendparts(s, b, n, NULL, 0) : result(write(s, b, n));
		printf("size %d send %d", n, sent);
		receive(s, i, 0);
		receive(observer, i, 1);
		puts("");
	}
	close(s);
	close(observer);
}

int main(void) {
	for (int how = 0; how <= 3; how++) {
		int s = openroute(PF_ROUTE);
		unsigned char b[32] = {};
		struct sockaddr to = {2, PF_ROUTE};
		if (!how) {
			printf("accept %d named %d sendto %d oob %d\n", result(accept(s, NULL, NULL)),
			       sendparts(s, b, 3, &to, 0), result(sendto(s, b, 3, 0, &to, 2)), sendparts(s, b, 3, NULL, MSG_OOB));
			printf("loop off %d on %d sendq %d packets %d\n", set(s, SO_USELOOPBACK, 0),
			       set(s, SO_USELOOPBACK, 1), get(s, SO_NWRITE), get(s, 0x1112));
		}
		if (set(s, SO_NOSIGPIPE, 1)) return 3;
		int rc = result(shutdown(s, how));
		struct pollfd p = {s, POLLIN | POLLOUT};
		if (poll(&p, 1, 0) < 0) return 4;
		printf("shutdown %d result %d poll %x read %d write %d repeat %d sizes %d/%d low %d/%d\n",
		       how, rc, p.revents, result(recv(s, b, sizeof b, MSG_DONTWAIT)), sendparts(s, b, 3, NULL, 0),
		       result(shutdown(s, how)), get(s, SO_RCVBUF), get(s, SO_SNDBUF), get(s, SO_RCVLOWAT), get(s, SO_SNDLOWAT));
		close(s);
	}
	int s = openroute(PF_ROUTE);
	unsigned char query[108] = {108, 0, 5, 0x11, [12] = 1, [92] = 16, AF_INET, 0, 0, 127, 0, 0, 1};
	if (shutdown(s, SHUT_RD)) return 7;
	printf("silent after shutdown %d\n", result(write(s, query, sizeof query)));
	close(s);
	s = openroute(PF_ROUTE);
	struct sockaddr to = {2, PF_ROUTE};
	int rc = result(connect(s, &to, sizeof to));
	socklen_t len = sizeof to;
	printf("connect %d set %d peer %d read %d buffer %d\n", rc, set(s, SO_USELOOPBACK, 0),
	       result(getpeername(s, &to, &len)), result(read(s, &to, sizeof to)), get(s, SO_RCVBUF));
	close(s);
	requests();
	return 0;
}
