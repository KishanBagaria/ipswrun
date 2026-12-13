// Exercise validation and empty statistics queries. No subscription to a
// traffic source is made on the host.
#include <errno.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

// sys/kern_control.h is absent from the iPhone SDK.
struct ctl_info { unsigned id; char name[96]; };
struct sockaddr_ctl {
	unsigned char len, family;
	unsigned short system;
	unsigned id, unit, reserved[5];
};
#define CTLIOCGINFO _IOWR('N', 3, struct ctl_info)

struct header { uint64_t context; uint32_t kind; uint16_t length, flags; };
struct request { struct header h; uint64_t source, events; uint32_t provider, pid; unsigned char uuid[16]; };
static int fd;
static int ask(int kind, unsigned size, unsigned provider, uint64_t source) {
	struct request q = {{0x0102030405060708ULL, kind, size, 3}, source, 0, provider};
	struct { struct header h; uint32_t error, pad; struct request echoed; } reply = {0};
	if (send(fd, &q, size, 0) != size) return 1;
	ssize_t n = recv(fd, &reply, sizeof reply, MSG_DONTWAIT);
	if (n < (ssize_t)sizeof(struct header) || reply.h.context != q.h.context || reply.h.length != n) return 1;
	if (reply.h.kind == 1 && (n != 24 + size || memcmp(&q, &reply.echoed, size))) return 1;
	printf("%d size %u provider %u source %lld: type %u flags %u length %zd error %u\n",
	    kind, size, provider, (long long)source, reply.h.kind, reply.h.flags, n, reply.error);
	return 0;
}

// A partial individual poll leaves a context even for an absent source.
// Switching query type and context sends a bare EAGAIN for the old one.
static int interrupt_poll(unsigned kind, uint64_t context) {
	struct { struct header h; uint64_t ref; } q = {{context, kind, sizeof q, 2}, 1};
	struct { struct header h; uint32_t error, pad; struct header echoed; uint64_t ref; } reply;
	if (send(fd, &q, sizeof q, 0) != sizeof q) return 1;
	if (context > 1) {
		ssize_t n = recv(fd, &reply, sizeof reply, MSG_DONTWAIT);
		if (n != 24 || reply.h.length != n || reply.h.kind != 1 || reply.h.flags ||
		    reply.h.context != context - 1 || reply.error != EAGAIN || reply.pad) return 1;
		printf("interrupted context %llu: error %u length %zd\n", reply.h.context, reply.error, n);
	}
	return recv(fd, &reply, sizeof reply, MSG_DONTWAIT) != sizeof reply ||
	    reply.h.context != context || reply.h.kind != 1 || reply.error != ENOENT ||
	    memcmp(&q.h, &reply.echoed, sizeof q.h) || q.ref != reply.ref;
}

int main(void) {
	fd = socket(PF_SYSTEM, SOCK_DGRAM, 2);
	struct ctl_info i = {.name = "com.apple.network.statistics"};
	if (ioctl(fd, CTLIOCGINFO, &i)) return 1;
	struct sockaddr_ctl to = {sizeof to, AF_SYSTEM, 2, i.id};
	if (connect(fd, (struct sockaddr *)&to, sizeof to)) return 1;
	// For ADD_SRC the provider is the first word after the header.
	if (ask(1001, 23, 0, 0) || ask(1001, 24, 0, 0) || ask(1001, 24, 0, 1) ||
	    ask(1001, 24, 0, 2) || ask(1001, 24, 0, 4) || ask(1001, 24, 0, 6) ||
	    ask(1001, 24, 0, 7) || ask(1001, 24, 0, 8) || ask(1001, 24, 0, 10)) return 1;
	if (ask(1002, 55, 0, 0) || ask(1002, 56, 0, 0) || ask(1002, 56, 0xffffffff, 0) ||
	    ask(1002, 56, 6, 0) || ask(1002, 56, 7, 0)) return 1;
	const int kinds[] = {1003, 1004, 1005, 1006, 1007, 1009};
	for (int j = 0; j < sizeof kinds / sizeof kinds[0]; j++) {
		int k = kinds[j];
		if (ask(k, 23, 0, 0) || ask(k, 24, 0, 1) || ask(k, 24, 0, UINT64_MAX)) return 1;
	}
	return interrupt_poll(1004, 1) || interrupt_poll(1005, 2) ||
	       interrupt_poll(1007, 3) || interrupt_poll(1009, 4);
}
