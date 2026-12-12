// UDP socket_fdinfo via descriptor or fileport, using only loopback.
// Check generated names and ports in place rather than printing them.
#include "socketinfo.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stddef.h>
#include <sys/time.h>
#include <sys/event.h>
#include <sys/select.h>

struct inet_info {
	uint32_t foreign, local;
	uint64_t generation;
	uint32_t flags, flow;
	uint8_t version, ttl, reserved[6];
	struct in6_addr peer, own;
	uint8_t tos, pad[3], hlim, spare[3];
	int32_t checksum;
	uint16_t index;
	int16_t hops;
};
_Static_assert(sizeof(struct inet_info) == 80, "in_sockinfo");

static char ip(struct in6_addr a) {
	if (IN6_IS_ADDR_UNSPECIFIED(&a)) return '-';
	if (IN6_IS_ADDR_LOOPBACK(&a)) return '6';
	if (!memcmp(&a, (char[12]){0}, 12) && !memcmp(a.s6_addr+12, "\x7f\0\0\1", 4)) return '4';
	if (IN6_IS_ADDR_V4MAPPED(&a)) return 'm';
	return '?';
}

static uint16_t connected_port;

static uint64_t report(const char *what, int fd, mach_port_t fp) {
	struct record r;
	if (query(fp ? 6 : 3, fp ? fp : (unsigned)fd, &r, sizeof r) != sizeof r) exit(1);
	if (r.kind != SOCK_DGRAM || r.protocol != IPPROTO_UDP || r.info != 1 ||
	    !r.socket || !r.pcb || r.socket == r.pcb || r.linger || r.queue || r.incomplete ||
	    r.limit || r.timeout || r.mark || r.reserved || memcmp(r.stat, (char[136]){0}, sizeof r.stat)) exit(2);
	struct inet_info in;
	memcpy(&in, (char *)&r + offsetof(struct record, peer), sizeof in);
	struct sockaddr_storage a;
	socklen_t n = sizeof a;
	if (getsockname(fd, (void *)&a, &n) || in.local != ((struct sockaddr_in *)&a)->sin_port) exit(3);
	n = sizeof a;
	int peer = getpeername(fd, (void *)&a, &n);
	if (!strcmp(what, "connected")) connected_port = ((struct sockaddr_in *)&a)->sin_port;
	uint16_t port = !strcmp(what, "shutdown") ? connected_port : peer ? 0 : ((struct sockaddr_in *)&a)->sin_port;
	if (in.foreign != port) exit(4);
	if (!in.generation || in.flow || in.hlim || in.index) exit(5);
	printf("%s af%d file%x/%x state%x opt%x err%u %c%c pcb%x v%x ttl%u tos%u cksum%d hops%d",
	    what, r.family, r.flags, r.status, r.state, r.options, r.error, ip(in.own), ip(in.peer),
	    in.flags, in.version, in.ttl, in.tos, in.checksum, in.hops);
	struct buffer bufs[] = {r.receive, r.send};
	for (int i = 0; i < 2; i++) {
		struct buffer b = bufs[i];
		printf(" [%u %u %u %u %u %x %u]", b.count, b.high, b.memory, b.max, b.low, b.flags, b.timeout);
	}
	putchar('\n');
	return in.generation;
}

static struct sockaddr *local(struct sockaddr_storage *s, int kind) {
	memset(s, 0, sizeof *s);
	if (!kind) {
		struct sockaddr_in *a = (void *)s;
		a->sin_family = AF_INET;
		a->sin_len = sizeof *a;
		a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	} else {
		struct sockaddr_in6 *a = (void *)s;
		a->sin6_family = AF_INET6;
		a->sin6_len = sizeof *a;
		inet_pton(AF_INET6, kind == 2 ? "::ffff:127.0.0.1" : "::1", &a->sin6_addr);
	}
	return (void *)s;
}

static void set(int s, int level, int option, int value) {
	if (setsockopt(s, level, option, &value, sizeof value)) exit(6);
}

static void run(int kind) {
	int af = kind ? AF_INET6 : AF_INET;
	int r = socket(af, SOCK_DGRAM, 0), s = socket(af, SOCK_DGRAM, IPPROTO_UDP);
	if (r < 0 || s < 0) exit(7);
	uint64_t gen = report("fresh", r, 0);
	if (report("second", s, 0) <= gen) exit(8);
	if (kind == 3) {
		set(r, IPPROTO_IPV6, IPV6_V6ONLY, 1);
		report("only", r, 0);
	}
	struct sockaddr_storage storage;
	struct sockaddr *dest = local(&storage, kind);
	socklen_t len = dest->sa_len;
	if (bind(r, dest, len) || getsockname(r, dest, &len)) exit(9);
	if (report("bound", r, 0) != gen) exit(10);
	if (connect(s, dest, len)) exit(11);
	report("connected", s, 0);
	char bytes[256] = {0};
	int sizes[] = {0, 1, 236};
	for (unsigned i = 0; i < sizeof sizes/sizeof *sizes; i++) {
		if (write(s, bytes, sizes[i]) != sizes[i]) exit(12);
		struct pollfd ready = {r, POLLIN, 0};
		if (poll(&ready, 1, 500) != 1) exit(13);
		report("queued", r, 0);
		if (recv(r, bytes, sizeof bytes, 0) != sizes[i]) exit(14);
	}
	report("drained", r, 0);
	report("sent", s, 0);
	if (disconnectx(s, 0, 0)) exit(20);
	report("disconnected", s, 0);
	if (connect(s, dest, len)) exit(21);
	report("reconnected", s, 0);
	if (kind) set(s, SOL_SOCKET, SO_RCVBUF, 4096);
	if (shutdown(s, SHUT_RDWR)) exit(15);
	report("shutdown", s, 0);
	close(r);
	close(s);
}

static void options(int af) {
	int s = socket(af, SOCK_DGRAM, 0);
	if (s < 0 || fcntl(s, F_SETFL, O_NONBLOCK)) exit(16);
	int opts[] = {SO_REUSEADDR, SO_REUSEPORT, SO_KEEPALIVE, SO_BROADCAST, SO_DONTROUTE, SO_TIMESTAMP};
	for (unsigned i = 0; i < sizeof opts/sizeof *opts; i++) set(s, SOL_SOCKET, opts[i], 1);
	set(s, SOL_SOCKET, SO_RCVBUF, 4096);
	set(s, SOL_SOCKET, SO_SNDBUF, 5096);
	set(s, SOL_SOCKET, SO_RCVLOWAT, 20);
	set(s, SOL_SOCKET, SO_SNDLOWAT, 30);
	struct timeval tv = {.tv_sec = 1, .tv_usec = 250000};
	if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv)) exit(17);
	if (af == AF_INET) {
		set(s, IPPROTO_IP, IP_TTL, 44);
		set(s, IPPROTO_IP, IP_TOS, 12);
		set(s, IPPROTO_IP, IP_BOUND_IF, 1);
	} else {
		set(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 44);
		set(s, IPPROTO_IPV6, IPV6_TCLASS, 12);
		set(s, IPPROTO_IPV6, IPV6_BOUND_IF, 1);
	}
	report("options", s, 0);
	if (af == AF_INET) {
		int recvopts[] = {7, 20, 24, 26, 27};
		for (unsigned i = 0; i < sizeof recvopts/sizeof *recvopts; i++) set(s, IPPROTO_IP, recvopts[i], 1);
		set(s, IPPROTO_IP, IP_PORTRANGE, IP_PORTRANGE_HIGH);
	} else {
		int recvopts[] = {35, 37, 61};
		for (unsigned i = 0; i < sizeof recvopts/sizeof *recvopts; i++) set(s, IPPROTO_IPV6, recvopts[i], 1);
		set(s, IPPROTO_IPV6, IPV6_PORTRANGE, IPV6_PORTRANGE_HIGH);
	}
	struct sockaddr_storage name;
	struct sockaddr *a = local(&name, af == AF_INET6);
	memset((char*)a+2, 0, a->sa_len-2);
	if (bind(s, a, a->sa_len)) exit(19);
	report("wildcard", s, 0);
	mach_port_t fp;
	if (fileport_makeport(s, &fp)) exit(18);
	report("fileport", s, fp);
	if (af == AF_INET6) set(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS, -1);
	set(s, SOL_SOCKET, SO_SNDBUF, 12);
	set(s, SOL_SOCKET, SO_RCVBUF, 12);
	report("shrink", s, fp);
	mach_port_deallocate(mach_task_self(), fp);
	close(s);
}

static void watches(void) {
	int r = socket(AF_INET, SOCK_DGRAM, 0), s = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_storage storage;
	struct sockaddr *dest = local(&storage, 0);
	socklen_t len = dest->sa_len;
	if (bind(r, dest, len) || getsockname(r, dest, &len)) exit(22);
	set(r, SOL_SOCKET, SO_RCVBUF, 2 << 20);
	set(r, SOL_SOCKET, SO_SNDBUF, 8 << 20);
	report("large", r, 0);
	int k = kqueue(), copy = dup(r);
	struct kevent changes[2];
	EV_SET(&changes[0], copy, EVFILT_READ, EV_ADD|EV_DISABLE, 0, 0, 0);
	EV_SET(&changes[1], r, EVFILT_WRITE, EV_ADD, 0, 0, 0);
	if (kevent(k, changes, 2, NULL, 0, NULL)) exit(23);
	report("watch", r, 0);
	close(copy);
	report("close-dup", r, 0);
	close(k);
	report("unwatch", r, 0);
	struct pollfd p = {r, POLLIN, 0};
	if (poll(&p, 1, 0)) exit(24);
	report("poll", r, 0);
	struct timeval tv = {0};
	fd_set rd, wr;
	FD_ZERO(&rd);
	FD_ZERO(&wr);
	FD_SET(r, &rd);
	FD_SET(r, &wr);
	if (select(r+1, &rd, &wr, NULL, &tv) != 1) exit(25);
	report("select", r, 0);
	if (sendto(s, "a", 1, 0, dest, len) != 1 || poll(&p, 1, 500) != 1) exit(26);
	report("wakeup", r, 0);
	close(r);
	close(s);
}

int main(void) {
	watches();
	for (int k = 0; k < 4; k++) run(k);
	options(AF_INET);
	options(AF_INET6);
	return 0;
}
