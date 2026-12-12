// Matrix only. The isolated machine has just the two UDP sockets below.
// Never run on a host: an unrestricted statistics subscription is system-wide.
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

struct ctl_info { unsigned id; char name[96]; };
struct sockaddr_ctl {
	unsigned char len, family;
	unsigned short system;
	unsigned id, unit, reserved[5];
};
#define CTLIOCGINFO _IOWR('N', 3, struct ctl_info)

struct header { uint64_t context; uint32_t kind; uint16_t size, flags; };
struct report {
	struct header h;
	uint64_t ref, events, rx_packets, rx_bytes, tx_packets, tx_bytes;
	unsigned char other[80];
};
static int fd;
static int ask(uint32_t kind, uint64_t ref) {
	struct { struct header h; uint64_t ref; } q = {{77, kind, sizeof q}, ref};
	return send(fd, &q, sizeof q, 0) != sizeof q;
}

static int success(void) {
	struct header h;
	return recv(fd, &h, sizeof h, MSG_DONTWAIT) != sizeof h ||
	    h.context != 77 || h.kind || h.size != sizeof h || h.flags;
}

static int show(const struct report *r) {
	if (r->h.kind != 10004 || r->h.size != sizeof *r || r->h.flags || r->events ||
	    memcmp(r->other, (unsigned char[80]){0}, 80)) return 1;
	printf("context %llu source %llu: received %llu packets %llu bytes, sent %llu packets %llu bytes\n",
	    r->h.context, r->ref, r->rx_packets, r->rx_bytes, r->tx_packets, r->tx_bytes);
	return 0;
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--isolated-guest") || getuid() != 0) return 2;
	int tx = socket(AF_INET, SOCK_DGRAM, 0), rx = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in peer = {.sin_len = sizeof peer, .sin_family = AF_INET,
	    .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t len = sizeof peer;
	if (bind(rx, (struct sockaddr *)&peer, len) || getsockname(rx, (struct sockaddr *)&peer, &len)) return 1;
	if (sendto(tx, "first", 5, 0, (struct sockaddr *)&peer, len) != 5) return 1;
	fd = socket(PF_SYSTEM, SOCK_DGRAM, 2);
	struct ctl_info i = {.name = "com.apple.network.statistics"};
	if (ioctl(fd, CTLIOCGINFO, &i)) return 1;
	struct sockaddr_ctl to = {sizeof to, AF_SYSTEM, 2, i.id};
	if (connect(fd, (struct sockaddr *)&to, sizeof to)) return 1;
	struct { struct header h; uint64_t filter, events; unsigned provider, pid; unsigned char uuid[16]; }
	    watch = {.h = {77, 1002, sizeof watch}, .provider = 4};
	if (send(fd, &watch, sizeof watch, 0) != sizeof watch) return 1;
	for (int index = 1; index <= 2; index++) {
		struct { struct header h; uint64_t ref; unsigned provider, reserved; } a;
		if (recv(fd, &a, sizeof a, MSG_DONTWAIT) != sizeof a || a.h.kind != 10001 ||
		    a.ref != index || a.provider != 4) return 1;
	}
	if (success()) return 1;
	struct report r[2];
	if (ask(1004, 1) || recv(fd, r, sizeof r, MSG_DONTWAIT) != sizeof r[0] || show(r)) return 1;
	char small[2];
	if (recv(rx, small, sizeof small, 0) != sizeof small) return 1;
	if (sendto(tx, "second", 6, 0, (struct sockaddr *)&peer, len) != 6) return 1;
	if (ask(1004, UINT64_MAX) || recv(fd, r, sizeof r, MSG_DONTWAIT) != sizeof r ||
	    show(r) || show(r+1) || success()) return 1;
	close(fd);
	close(rx);
	close(tx);
	return 0;
}
