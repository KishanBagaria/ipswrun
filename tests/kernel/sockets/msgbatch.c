// recvmsg_x dequeues records before copyout. Compare what remains after each error.
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

struct msghdr_x {
	struct msghdr h;
	size_t len;
};
ssize_t recvmsg_x(int, const struct msghdr_x *, unsigned, int);
ssize_t sendmsg_x(int, const struct msghdr_x *, unsigned, int);

static struct msghdr_x m[1025];
static struct iovec parts[1025];
static char data[1025][8], name[32], ctrl[64];

static void fill(unsigned n) {
	for (unsigned i = 0; i < n; i++) {
		memset(data[i], 0, sizeof data[i]);
		parts[i] = (struct iovec){data[i], sizeof data[i]};
		m[i] = (struct msghdr_x){{.msg_iov = parts + i, .msg_iovlen = 1, .msg_flags = 7}, 99};
	}
}

static int result(ssize_t n) {
	return n < 0 ? -errno : (int)n;
}

static void receive(int fd, const char *label, struct msghdr_x *msgs, unsigned n) {
	int r = result(recvmsg_x(fd, msgs, n, MSG_DONTWAIT));
	char tail[32];
	int left = result(recv(fd, tail, sizeof tail, MSG_DONTWAIT));
	printf("%s %d first %zu %d %u %u second %zu left %d\n", label, r, m[0].len,
	       m[0].h.msg_flags, m[0].h.msg_namelen, m[0].h.msg_controllen, m[1].len, left);
}

static void batches(int type) {
	int f[2];
	socketpair(AF_LOCAL, type, 0, f);
	fill(2);
	receive(f[1], "empty", (void *)1, 1);
	for (int i = 0; i < 10; i++) {
		fill(3);
		send(f[0], "first", 5, 0);
		send(f[0], "second", 6, 0);
		send(f[0], "last", 4, 0);
		switch (i) {
		case 0: parts[0].iov_len = 2; break;
		case 1: parts[0].iov_len = 0; break;
		case 2: m[0].h.msg_iovlen = 0; break;
		case 3: m[1].h.msg_iovlen = 1025; break;
		case 4: m[1].h.msg_iov = (void *)1; break;
		case 5: parts[0].iov_base = (void *)1; break;
		case 6: m[0].h.msg_name = name; m[0].h.msg_control = ctrl; break;
		case 7: m[0].h.msg_name = name; m[0].h.msg_namelen = 1;
		        m[0].h.msg_control = ctrl; m[0].h.msg_controllen = sizeof ctrl; break;
		case 8: m[0].h.msg_namelen = 11; m[0].h.msg_controllen = 12; break;
		}
		printf("%d ", i);
		receive(f[1], "batch", i == 9 ? (void *)1 : m, 2);
		while (recv(f[1], data[0], sizeof data[0], MSG_DONTWAIT) > 0) {}
	}
	fill(2);
	shutdown(f[1], SHUT_RD);
	receive(f[1], "end", m, 2);
	close(f[0]); close(f[1]);
}

static void rights(int type) {
	int f[2], p[2];
	socketpair(AF_LOCAL, type, 0, f);
	pipe(p);
	fill(2);
	struct cmsghdr *c = (void *)ctrl;
	*c = (struct cmsghdr){CMSG_LEN(sizeof(int)), SOL_SOCKET, SCM_RIGHTS};
	memcpy(CMSG_DATA(c), &p[0], sizeof(int));
	// The second message alone has control data.
	m[1].h.msg_control = ctrl;
	m[1].h.msg_controllen = c->cmsg_len;
	printf("rights sent %d", result(sendmsg_x(f[0], m, 2, MSG_DONTWAIT)));
	fill(2);
	char other[64] = {0};
	memset(ctrl, 0, sizeof ctrl);
	m[0].h.msg_control = ctrl;
	m[1].h.msg_control = other;
	m[0].h.msg_controllen = m[1].h.msg_controllen = sizeof ctrl;
	int got = result(recvmsg_x(f[1], m, 2, MSG_DONTWAIT));
	printf(" got %d controls %u %u", got, m[0].h.msg_controllen, m[1].h.msg_controllen);
	for (int i = 0; i < got; i++) {
		c = CMSG_FIRSTHDR(&m[i].h);
		if (c && c->cmsg_type == SCM_RIGHTS && c->cmsg_len == CMSG_LEN(sizeof(int))) {
			int fd;
			memcpy(&fd, CMSG_DATA(c), sizeof fd);
			write(p[1], "x", 1);
			char b = 0;
			printf(" pipe %d", read(fd, &b, 1) == 1 && b == 'x');
			close(fd);
		}
	}
	puts("");
	close(p[0]); close(p[1]);
	close(f[0]); close(f[1]);
}

static void tcp(void) {
	int listener = socket(AF_INET, SOCK_STREAM, 0), sender = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in in = {.sin_len = sizeof in, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t size = sizeof in;
	if (bind(listener, (void *)&in, size) || getsockname(listener, (void *)&in, &size) ||
	    listen(listener, 1) || connect(sender, (void *)&in, size))
		return;
	int fd = accept(listener, NULL, NULL);
	send(sender, "stream", 6, 0);
	char byte;
	recv(fd, &byte, 1, MSG_PEEK);
	fill(2);
	parts[0].iov_len = 2;
	receive(fd, "tcp", m, 2);
	close(fd); close(sender); close(listener);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	batches(SOCK_DGRAM);
	batches(SOCK_STREAM);
	rights(SOCK_DGRAM);
	rights(SOCK_STREAM);
	tcp();
	int f[2];
	socketpair(AF_LOCAL, SOCK_DGRAM, 0, f);
	fill(2);
	m[0].h.msg_name = (void *)1;
	m[0].h.msg_namelen = 4;
	printf("address %d\n", result(sendmsg_x(f[0], m, 1, 0)));
	fill(2);
	receive(f[1], "named", m, 2);
	printf("skip %d\n", result(sendmsg_x(-1, m, 1, 0x40000)));
	printf("flags %d\n", result(sendmsg_x(f[0], (void *)1, 1, MSG_OOB)));
	printf("zero %d\n", result(sendmsg_x(f[0], m, 0, MSG_OOB)));
	parts[1].iov_len = 2049;
	printf("oversize %d\n", result(sendmsg_x(f[0], m, 2, 0)));
	fill(2);
	receive(f[1], "before oversize", m, 2);
	m[1].h.msg_control = (void *)1;
	m[1].h.msg_controllen = 16;
	printf("control %d\n", result(sendmsg_x(f[0], m, 2, 0)));
	fill(2);
	receive(f[1], "before fault", m, 2);
	close(f[0]); close(f[1]);
	socketpair(AF_LOCAL, SOCK_STREAM, 0, f);
	fill(1025);
	for (int i = 0; i < 1025; i++) parts[i].iov_len = 0;
	printf("large %d\n", result(sendmsg_x(f[0], m, 1025, MSG_DONTWAIT)));
	static char large[1024 * 1024];
	fcntl(f[0], F_SETFL, O_NONBLOCK);
	parts[0] = (struct iovec){large, sizeof large};
	int sent = result(sendmsg_x(f[0], m, 1, MSG_DONTWAIT));
	int got = result(recv(f[1], large, sizeof large, MSG_DONTWAIT));
	printf("partial %d received prefix %d\n", sent, got > 0 && got < (int)sizeof large);
	close(f[0]); close(f[1]);
	return 0;
}
