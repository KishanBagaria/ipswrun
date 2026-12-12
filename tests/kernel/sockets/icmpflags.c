// ICMP datagram sockets connected only to 127.0.0.1 and ::1. Check flags
// before sending, since a host firewall may discard loopback replies.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/filio.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <unistd.h>

#ifndef SO_NUMRCVPKT
#define SO_NUMRCVPKT 0x1112
#endif

static int option(int s, int name) {
	int v = -1;
	socklen_t n = sizeof v;
	return getsockopt(s, SOL_SOCKET, name, &v, &n) ? -errno : v;
}

static int control(int s, unsigned long cmd) {
	int v = -1;
	return ioctl(s, cmd, &v) ? -errno : v;
}

static void state(int s) {
	printf("available %d first %d count %d mark %d\n", control(s, FIONREAD),
	    option(s, SO_NREAD), option(s, SO_NUMRCVPKT), control(s, SIOCATMARK));
}

static void receive(int s, int flags, int room) {
	uint8_t data[64] = {0}, from[32] = {0};
	struct iovec iov = {data, room};
	struct msghdr msg = {.msg_name = from, .msg_namelen = sizeof from, .msg_iov = &iov, .msg_iovlen = 1};
	ssize_t n = recvmsg(s, &msg, flags);
	printf("receive %x room %d result %zd flags %x name %u family %u\n",
	    flags, room, n < 0 ? -errno : n, msg.msg_flags, msg.msg_namelen, from[1]);
}

static void echo(int s, int six, int flags) {
	uint8_t data[12] = {six ? 128 : 8, 0, 0, 0, 0x12, 0x34, 0, 1, 1, 2, 3, 4};
	if (!six) {
		unsigned sum = 0;
		for (unsigned i = 0; i < sizeof data; i += 2) sum += (data[i] << 8) | data[i+1];
		data[2] = ~sum >> 8;
		data[3] = ~sum;
	}
	ssize_t n = send(s, data, sizeof data, flags);
	printf("send %x result %zd\n", flags, n < 0 ? -errno : n);
}

static void run(int six) {
	int s = socket(six ? AF_INET6 : AF_INET, SOCK_DGRAM, six ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
	if (s < 0) { perror("socket"); exit(1); }
	struct sockaddr_in ip = {.sin_len = sizeof ip, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	struct sockaddr_in6 ip6 = {.sin6_len = sizeof ip6, .sin6_family = AF_INET6, .sin6_addr = in6addr_loopback};
	if (connect(s, six ? (void *)&ip6 : (void *)&ip, six ? sizeof ip6 : sizeof ip)) { perror("connect"); exit(2); }
	printf("IPv%d\n", six ? 6 : 4);
	int owner = getpid();
	printf("owner initial %d", control(s, SIOCGPGRP));
	if (ioctl(s, SIOCSPGRP, &owner)) exit(3);
	int sentinel = 1234567;
	int r = ioctl(s, FIOGETOWN, &sentinel);
	printf(" group %d getown %d unchanged %d", control(s, SIOCGPGRP) == owner, r, sentinel == 1234567);
	owner = -getpgrp();
	if (ioctl(s, FIOSETOWN, &owner)) exit(4);
	printf(" negative %d\n", control(s, SIOCGPGRP) == owner);
	owner = 0;
	if (ioctl(s, SIOCSPGRP, &owner)) exit(5);
	state(s);
	receive(s, 0x20000, 16);
	receive(s, MSG_DONTWAIT, 0);
	for (uint32_t bit = 1; bit; bit <<= 1) receive(s, bit | MSG_DONTWAIT, 16);
	receive(s, MSG_DONTWAIT | MSG_PEEK | MSG_WAITALL, 0);
	struct sockaddr_storage addr;
	socklen_t length = sizeof addr;
	char byte;
	ssize_t n = recvfrom(s, &byte, 0, MSG_DONTWAIT, (void *)&addr, &length);
	printf("empty recvfrom %zd name %u\n", n, length);
	for (uint32_t bit = 1; bit; bit <<= 1) echo(s, six, bit);
	echo(s, six, MSG_EOR | MSG_NOSIGNAL);
	echo(s, six, MSG_DONTROUTE | MSG_DONTWAIT);
	echo(s, six, MSG_WAITALL | MSG_PEEK | 0x20000);
	close(s);
}

int main(void) {
	run(0);
	run(1);
	return 0;
}
