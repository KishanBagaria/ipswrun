// The older way to be told where a datagram of the newer Internet was sent to (the option 19,
// IPV6_2292PKTINFO, which libresolv sets): what the option is said to be once set, what the
// newer option (61, IPV6_RECVPKTINFO) is then said to be, and what comes beside a datagram
// for each of them. It prints the same on a Mac as under ipswrun.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void said(int s, const char *what, int option) {
	int v = -1;
	socklen_t n = sizeof v;
	if (getsockopt(s, IPPROTO_IPV6, option, &v, &n))
		printf("  %s is not said: %s\n", what, strerror(errno));
	else
		printf("  %s is said to be %d, in %u bytes\n", what, v, n);
}

static void set(int s, const char *what, int option, int v, socklen_t n) {
	long long wide = v;
	int r = setsockopt(s, IPPROTO_IPV6, option, &wide, n);
	printf("%s set to %d in %u bytes: %s\n", what, v, n, r ? strerror(errno) : "done");
}

static void pass(int s) {
	struct sockaddr_in6 to;
	socklen_t n = sizeof to;
	getsockname(s, (struct sockaddr *)&to, &n);
	sendto(s, "hi", 2, 0, (struct sockaddr *)&to, n);
	char data[16], beside[256];
	struct iovec v = {data, sizeof data};
	struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = beside, .msg_controllen = sizeof beside};
	ssize_t got = recvmsg(s, &m, 0);
	printf("  a datagram of %zd bytes with %u bytes beside it, flags %#x\n", got, (unsigned)m.msg_controllen, m.msg_flags);
	for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
		printf("    level %d kind %d, %u bytes:", c->cmsg_level, c->cmsg_type, (unsigned)c->cmsg_len);
		for (unsigned i = 0; i < c->cmsg_len - CMSG_LEN(0); i++)
			printf(" %02x", CMSG_DATA(c)[i]);
		printf("\n");
	}
}

int main(void) {
	int s = socket(AF_INET6, SOCK_DGRAM, 0);
	struct sockaddr_in6 a = {.sin6_len = sizeof a, .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
	if (bind(s, (struct sockaddr *)&a, sizeof a)) {
		printf("bind: %s\n", strerror(errno));
		return 1;
	}
	said(s, "the older", 19), said(s, "the newer", 61);
	set(s, "the older", 19, 1, 4);
	said(s, "the older", 19), said(s, "the newer", 61);
	pass(s);
	set(s, "the newer", 61, 1, 4);
	said(s, "the older", 19), said(s, "the newer", 61);
	pass(s);
	set(s, "the older", 19, 0, 4);
	said(s, "the older", 19), said(s, "the newer", 61);
	pass(s);
	set(s, "the older", 19, 5, 4);
	said(s, "the older", 19), said(s, "the newer", 61);
	pass(s);
	set(s, "the newer", 61, 0, 4);
	said(s, "the older", 19), said(s, "the newer", 61);
	pass(s);
	set(s, "the older", 19, 1, 1);
	set(s, "the older", 19, 1, 2);
	set(s, "the older", 19, 1, 8);
	set(s, "the older", 19, 1, 0);
	said(s, "the older", 19);
	int four = socket(AF_INET, SOCK_DGRAM, 0);
	set(four, "the older, of a socket of the older Internet,", 19, 1, 4);
	return 0;
}
