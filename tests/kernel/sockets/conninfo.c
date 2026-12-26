// Compare TCP_INFO, TCP_CONNECTION_INFO and the auxiliary part of SIOCGCONNINFO
// on our own loopback sockets. Sequence numbers vary between runs.
// Check how they relate to each other and to the data we actually transferred.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed at %d: %s\n", __LINE__, #x); exit(1); } } while (0)

struct request {
	uint32_t id, flags, ifindex, error;
	void *src;
	uint32_t srclen, pad1;
	void *dst;
	uint32_t dstlen, kind;
	void *aux;
	uint32_t auxlen, pad2;
};

// The prefix of tcp_private.h's append-only tcp_info.
#pragma pack(push, 4)
struct info {
	uint8_t state, options, send_scale, receive_scale;
	uint32_t flags, rto, smss, rmss, rtt, srtt, rttvar, best, threshold, cwnd;
	uint32_t rcv, snd, next, peer_next, ifindex, queued;
	uint64_t packets, bytes, retransmitted, unacked, received, read;
};
#pragma pack(pop)

static struct info report(int fd, unsigned flags, int state, socklen_t len) {
	struct tcp_connection_info brief;
	unsigned char data[512], aux[512], local[32], remote[32];
	socklen_t n = sizeof brief;
	CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &brief, &n) && n == sizeof brief);
	n = sizeof data;
	CHECK(!getsockopt(fd, IPPROTO_TCP, 0x200, data, &n) && n >= sizeof(struct info));
	struct request c = {1, 0, 0, 0, local, sizeof local, 0, remote, sizeof remote, 0, aux, sizeof aux};
	CHECK(!ioctl(fd, 0xc0407398, &c));
	CHECK(c.flags == flags && c.ifindex == 1 && c.error == 0 && c.kind == 1 && c.auxlen == n);
	CHECK(c.srclen == len && c.dstlen == len && local[0] == len && remote[0] == len);
	CHECK(local[1] == remote[1] && (local[2] || local[3]) && (remote[2] || remote[3]));
	struct info v, a;
	memcpy(&v, data, sizeof v);
	memcpy(&a, aux, sizeof a);
	CHECK(v.state == state && a.state == state && brief.tcpi_state == state);
	CHECK(a.bytes == v.bytes && a.read == v.read && a.next == v.next && a.peer_next == v.peer_next);
	CHECK(v.bytes == brief.tcpi_txbytes && v.read == brief.tcpi_rxbytes);
	CHECK(v.packets == brief.tcpi_txpackets && v.received == brief.tcpi_rxpackets);
	CHECK(v.options == brief.tcpi_options && v.smss == brief.tcpi_maxseg && v.smss == v.rmss);
	CHECK(v.ifindex == 1 && v.send_scale == brief.tcpi_snd_wscale && v.receive_scale == brief.tcpi_rcv_wscale);
	return v;
}

static void prefixes(int fd, socklen_t len) {
	unsigned char local[32], aux[64];
	memset(local, 0xee, sizeof local);
	memset(aux, 0xee, sizeof aux);
	struct request c = {2, 0, 0, 0, local, 4, 0, NULL, 0, 0, aux, 8};
	CHECK(ioctl(fd, 0xc0407398, &c) == -1 && errno == EINVAL && local[0] == 0xee);
	c.id = UINT32_MAX;
	CHECK(!ioctl(fd, 0xc0407398, &c));
	CHECK(c.srclen == 4 && local[0] == len && local[4] == 0xee && c.dstlen == len);
	CHECK(c.auxlen == 8 && aux[0] == 4 && aux[8] == 0xee);
	c = (struct request){.srclen = 41, .auxlen = 19};
	CHECK(!ioctl(fd, 0xc0407398, &c) && c.srclen == 41 && c.auxlen == 19);
}

static void tcp(int six) {
	int family = six ? AF_INET6 : AF_INET;
	struct sockaddr_in v4 = {.sin_len = 16, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	struct sockaddr_in6 v6 = {.sin6_len = 28, .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
	struct sockaddr *addr = six ? (void *)&v6 : (void *)&v4;
	socklen_t len = addr->sa_len;
	int l = socket(family, SOCK_STREAM, 0), s = socket(family, SOCK_STREAM, 0);
	CHECK(!bind(l, addr, len) && !getsockname(l, addr, &len));
	close(l); // an open but non-listening socket times out instead of refusing
	int failed = socket(family, SOCK_STREAM, 0);
	CHECK(connect(failed, addr, len) == -1 && errno == ECONNREFUSED);
	struct info refused = report(failed, 0, 0, len);
	CHECK(!refused.flags && refused.unacked == 1 && !refused.bytes && !refused.read && !refused.peer_next);
	close(failed);
	l = socket(family, SOCK_STREAM, 0);
	CHECK(!bind(l, addr, len));
	CHECK(!listen(l, 1) && !connect(s, addr, len));
	int t = accept(l, NULL, NULL);
	CHECK(t >= 0);
	struct info client = report(s, 0x82, 4, len), server = report(t, 0xe2, 4, len);
	CHECK(!client.bytes && !server.bytes && !client.packets && !server.packets);
	CHECK(client.next == server.peer_next && client.peer_next == server.next);
	CHECK(client.rcv && client.snd && client.srtt && client.smss == (six ? 16312 : 16332));
	prefixes(s, len);
	char b[10];
	CHECK(write(s, "abcde", 5) == 5 && read(t, b, 5) == 5);
	CHECK(write(t, "xy", 2) == 2 && read(s, b, 2) == 2);
	struct info sent = report(s, 0x82, 4, len), other = report(t, 0xe2, 4, len);
	CHECK(sent.bytes == 5 && sent.read == 2 && sent.packets == 1 && sent.received == 1);
	CHECK(other.read == 5 && other.bytes == 2 && other.received == 1 && other.packets == 1);
	CHECK(sent.next == client.next + 5 && sent.peer_next == server.next + 2);
	CHECK(sent.next == other.peer_next && sent.peer_next == other.next);
	CHECK(!shutdown(t, SHUT_WR) && !read(s, b, 1));
	struct info eof = report(s, 0x82, 5, len);
	CHECK(eof.peer_next == sent.peer_next + 1 && eof.received == 2 && eof.read == 2);
	usleep(10000); // allow the ACK of the FIN to arrive on a Mac
	struct info fin = report(t, 0xe2, 9, len);
	CHECK(fin.next == eof.peer_next && fin.packets == 1);
	CHECK(!shutdown(s, SHUT_WR) && !read(t, b, 1));
	usleep(10000);
	report(s, 0, 0, len);
	report(t, 0x60, 10, len);
	printf("IPv%d TCP: refused, established, 5 bytes out, 2 back, FINs and time wait\n", six ? 6 : 4);
	close(t); close(s); close(l);
}

static void udp(int six, int mapped) {
	struct sockaddr_in v4 = {.sin_len = 16, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	struct sockaddr_in6 v6 = {.sin6_len = 28, .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
	struct sockaddr *addr = six ? (void *)&v6 : (void *)&v4;
	socklen_t len = addr->sa_len;
	int s = socket(addr->sa_family, SOCK_DGRAM, 0);
	int t = socket(mapped ? AF_INET : addr->sa_family, SOCK_DGRAM, 0);
	struct sockaddr *bind_addr = mapped ? (void *)&v4 : addr;
	socklen_t bind_len = bind_addr->sa_len;
	CHECK(!bind(t, bind_addr, bind_len) && !getsockname(t, bind_addr, &bind_len));
	if (mapped) {
		CHECK(inet_pton(AF_INET6, "::ffff:127.0.0.1", &v6.sin6_addr) == 1);
		v6.sin6_port = v4.sin_port;
	}
	struct request c = {0};
	CHECK(!ioctl(s, 0xc0407398, &c) && c.flags == 0x60 && !c.ifindex && !c.kind && !c.auxlen);
	CHECK(c.srclen == len && c.dstlen == len);
	CHECK(!ioctl(t, 0xc0407398, &c) && c.flags == 0x20 && c.ifindex == 1);
	CHECK(!connect(s, addr, len));
	unsigned char local[32], remote[32];
	c = (struct request){.src = local, .srclen = sizeof local, .dst = remote, .dstlen = sizeof remote};
	CHECK(!ioctl(s, 0xc0407398, &c) && c.flags == 0x82 && !c.error);
	CHECK(c.ifindex == 0 || (six && !mapped && c.ifindex == 1));
	CHECK(c.srclen == len && c.dstlen == len && remote[1] == addr->sa_family);
	if (mapped) v6.sin6_addr.s6_addr[10] = v6.sin6_addr.s6_addr[11] = 0;
	CHECK(!memcmp(remote, addr, len) && !memcmp(local + 4, remote + 4, len - 4));
	char b;
	CHECK(write(s, "a", 1) == 1 && read(t, &b, 1) == 1);
	CHECK(!ioctl(s, 0xc0407398, &c) && c.ifindex == 1 && !c.error);
	close(t);
	CHECK(write(s, "b", 1) == 1);
	for (int i = 0; i < 100 && !c.error; i++) {
		usleep(1000);
		CHECK(!ioctl(s, 0xc0407398, &c));
	}
	CHECK(c.error == ECONNREFUSED);
	int error;
	socklen_t n = sizeof error;
	CHECK(!getsockopt(s, SOL_SOCKET, SO_ERROR, &error, &n) && error == ECONNREFUSED);
	CHECK(!ioctl(s, 0xc0407398, &c) && !c.error);
	printf("%s UDP: addresses, outgoing interface, pending error until SO_ERROR\n",
	    mapped ? "mapped" : six ? "IPv6" : "IPv4");
	close(s);
}

int main(void) {
	tcp(0);
	tcp(1);
	udp(0, 0);
	udp(1, 0);
	udp(1, 1);
	return 0;
}
