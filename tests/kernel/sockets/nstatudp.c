// Matrix only. The isolated machine has just the UDP and TCP sockets below.
// Never run on a host: an unrestricted statistics subscription is system-wide.
#include <netinet/in.h>
#include <errno.h>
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
	unsigned char other[60];
	uint32_t attempts, successes, minimum, average;
	uint32_t rttvar;
};
struct added { struct header h; uint64_t ref; unsigned provider, reserved; };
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
	    memcmp(r->other, (unsigned char[60]){0}, 60) || r->attempts || r->successes || r->minimum || r->average || r->rttvar) return 1;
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
		struct added a;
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
	// Twenty-eight reports fit in a 4096-byte cluster. The oldest
	// source must start the next datagram and retain its own counters.
	int idle[27];
	struct added a;
	for (int index = 0; index < 27; index++) {
		idle[index] = socket(AF_INET, SOCK_DGRAM, 0);
		if (idle[index] < 0 || recv(fd, &a, sizeof a, MSG_DONTWAIT) != sizeof a ||
		    a.h.kind != 10001 || a.ref != index + 3 || a.provider != 4) return 1;
	}
	struct report batch[29];
	if (ask(1004, UINT64_MAX) ||
	    recv(fd, batch, sizeof batch, MSG_DONTWAIT) != 28 * sizeof *batch ||
	    recv(fd, batch + 28, sizeof *batch, MSG_DONTWAIT) != sizeof *batch ||
	    memcmp(batch + 27, r, sizeof r) || success()) return 1;
	for (int index = 0; index < 27; index++) {
		struct report expected = {.h = {0, 10004, sizeof expected}, .ref = 29 - index};
		if (memcmp(batch + index, &expected, sizeof expected)) return 1;
	}
	puts("29 UDP counts in two datagrams, newest first");
	close(fd);
	fd = socket(PF_SYSTEM, SOCK_DGRAM, 2);
	if (connect(fd, (struct sockaddr *)&to, sizeof to)) return 1;
	watch.filter = 0x400000; // NSTAT_FILTER_PROVIDER_NOZEROBYTES
	if (send(fd, &watch, sizeof watch, 0) != sizeof watch) return 1;
	for (int index = 1; index <= 29; index++) {
		if (recv(fd, &a, sizeof a, MSG_DONTWAIT) != sizeof a || a.h.kind != 10001 ||
		    a.ref != index || a.provider != 4) return 1;
	}
	struct { struct header h; unsigned error, pad; struct header request; uint64_t ref; } err;
	if (success() || ask(1004, 1) || recv(fd, &err, sizeof err, MSG_DONTWAIT) != sizeof err ||
	    err.h.kind != 1 || err.h.context != 77 || err.error != EAGAIN ||
	    err.request.kind != 1004 || err.ref != 1) return 1;
	if (ask(1004, UINT64_MAX) || recv(fd, batch, sizeof batch, MSG_DONTWAIT) != sizeof r ||
	    batch[0].ref != 29 || batch[0].tx_bytes != 11 ||
	    batch[1].ref != 28 || batch[1].rx_bytes != 11 || success()) return 1;
	puts("idle source retries, aggregate keeps two active sources");
	close(fd);
	for (int index = 0; index < 27; index++) close(idle[index]);
	fd = socket(PF_SYSTEM, SOCK_DGRAM, 2);
	if (connect(fd, (struct sockaddr *)&to, sizeof to)) return 1;
	watch.filter = 4 | 8 | 16 | 0x20 | 0x40 | 0x10000; // external links only
	watch.events = 0x20; // state change events are filtered too
	if (send(fd, &watch, sizeof watch, 0) != sizeof watch) return 1;
	for (int index = 1; index <= 2; index++) {
		if (recv(fd, &a, sizeof a, MSG_DONTWAIT) != sizeof a || a.h.kind != 10001 ||
		    a.ref != index || a.provider != 4) return 1;
	}
	if (success()) return 1;
	const unsigned queries[] = {1004, 1005, 1007, 1009};
	for (unsigned i = 0; i < sizeof queries / sizeof *queries; i++) {
		if (ask(queries[i], UINT64_MAX) || success()) return 1;
		if (ask(queries[i], 1) || recv(fd, &err, sizeof err, MSG_DONTWAIT) != sizeof err ||
		    err.h.kind != 1 || err.error != ENOENT || err.request.kind != queries[i] || err.ref != 1) return 1;
	}
	puts("filtered counts, descriptions, updates and details");
	watch.filter = 1 | 2 | 8; // unknown or loopback or Wi-Fi
	watch.events = 0;
	watch.provider = 2;
	if (send(fd, &watch, sizeof watch, 0) != sizeof watch || success()) return 1;
	int tcp = socket(AF_INET, SOCK_STREAM, 0);
	if (recv(fd, &a, sizeof a, MSG_DONTWAIT) != sizeof a || a.h.kind != 10001 ||
	    a.ref != 3 || a.provider != 2) return 1;
	for (int listening = 0; listening <= 1; listening++) {
		if (listening && listen(tcp, 1)) return 1;
		struct report expected = {.h = {0, 10004, sizeof expected}, .ref = 3, .rttvar = 250 << 4};
		if (ask(1004, UINT64_MAX) || recv(fd, r, sizeof r, MSG_DONTWAIT) != sizeof expected ||
		    memcmp(r, &expected, sizeof expected) || success()) return 1;
		printf("TCP listening %d, initial RTT variance %u\n", listening, r->rttvar);
	}
	for (int index = 1; index <= 2; index++) {
		struct { struct header h; uint64_t ref; } removed;
		if (close(index == 1 ? rx : tx) ||
		    recv(fd, &removed, sizeof removed, MSG_DONTWAIT) != sizeof removed ||
		    removed.h.kind != 10002 || removed.h.flags != 16 || removed.h.context ||
		    removed.h.size != sizeof removed || removed.ref != index) return 1;
		printf("filtered UDP source %llu removed\n", removed.ref);
	}
	// One new source for the client, another for the queued connection.
	struct sockaddr_in addr;
	socklen_t addrlen = sizeof addr;
	int client = socket(AF_INET, SOCK_STREAM, 0);
	if (getsockname(tcp, (struct sockaddr *)&addr, &addrlen)) return 1;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (connect(client, (struct sockaddr *)&addr, addrlen) || write(client, "hello", 5) != 5) return 1;
	for (int index = 4; index <= 5; index++) {
		if (recv(fd, &a, sizeof a, MSG_DONTWAIT) != sizeof a || a.h.kind != 10001 ||
		    a.ref != index || a.provider != 2) return 1;
	}
	for (int index = 4; index <= 5; index++) {
		if (ask(1004, index) || recv(fd, r, sizeof r, MSG_DONTWAIT) != sizeof *r ||
		    r->ref != index || r->attempts != 1 || r->successes != 1 ||
		    !r->average || r->minimum > r->average || r->tx_packets != (index == 4) ||
		    r->rx_packets != (index == 5) || r->tx_bytes != (index == 4 ? 5 : 0) ||
		    r->rx_bytes != (index == 5 ? 5 : 0)) return 1;
	}
	int accepted = accept(tcp, NULL, NULL);
	char payload[5];
	if (read(accepted, payload, sizeof payload) != 5 || write(accepted, "ok", 2) != 2 ||
	    ask(1004, 5) || recv(fd, r, sizeof r, MSG_DONTWAIT) != sizeof *r ||
	    r->ref != 5 || r->rx_bytes != 5 || r->tx_bytes != 2) return 1;
	puts("TCP counters follow a queued connection through accept and reply");
	close(fd);
	close(accepted);
	close(client);
	close(tcp);

	// Suppression hides the additions, not the sources. Poll 101
	// sockets across the platform's page boundary without subscribing
	// to any host traffic. Each silent zero-byte source consumes a slot.
	fd = socket(PF_SYSTEM, SOCK_DGRAM, 2);
	if (connect(fd, (struct sockaddr *)&to, sizeof to)) return 1;
	watch.filter = 0x100000 | 0x400000;
	watch.provider = 4;
	if (send(fd, &watch, sizeof watch, 0) != sizeof watch || success()) return 1;
	int sources[101];
	for (int i = 0; i < 101; i++) {
		sources[i] = socket(AF_INET, SOCK_DGRAM, 0);
		if (sources[i] < 0) return 1;
	}
	if (sendto(sources[0], "a", 1, 0, (struct sockaddr *)&peer, len) != 1) return 1;
	struct { struct header h; uint64_t ref; } poll = {{78, 1004, sizeof poll, 2}, UINT64_MAX};
	unsigned pages = 0;
	for (;;) {
		if (++pages > 3 || send(fd, &poll, sizeof poll, 0) != sizeof poll) return 1;
		ssize_t n = recv(fd, r, sizeof r, MSG_DONTWAIT);
		if (n == sizeof r[0]) {
			if (r->ref != 1 || r->tx_bytes != 1 || r->tx_packets != 1 || r->h.kind != 10004) return 1;
			struct header h;
			if (recv(fd, &h, sizeof h, MSG_DONTWAIT) != sizeof h || h.context != 78 || h.kind || h.flags) return 1;
			break;
		}
		if (n != sizeof(struct header) || r->h.kind || r->h.flags != 2 || r->h.context != 78) return 1;
	}
	printf("101 silent additions, one active source in %u pages\n", pages);
	close(fd);
	for (int i = 0; i < 101; i++) close(sources[i]);
	return 0;
}
