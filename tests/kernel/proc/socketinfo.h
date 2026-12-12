#pragma once
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

extern int fileport_makeport(int, mach_port_t *);
extern int __proc_info(int, int, int, uint64_t, void *, int);

struct buffer {
	uint32_t count, high, memory, max, low;
	uint16_t flags, timeout;
};
struct record {
	uint32_t flags, status;
	int64_t offset;
	uint32_t type, guard;
	char stat[136];
	uint64_t socket, pcb;
	int kind, protocol, family;
	uint16_t options, linger, state, queue, incomplete, limit, timeout, error;
	uint32_t mark;
	struct buffer receive, send;
	int info, reserved;
	uint64_t peer, peerpcb;
	uint8_t name[255], other[255];
};
_Static_assert(sizeof(struct record) == 792, "socket_fdinfo");

static int query(int call, unsigned name, void *out, int size) {
	int n = __proc_info(call, getpid(), 3, name, out, size);
	return n < 0 ? -errno : n;
}

static struct record get(int call, unsigned name) {
	struct record r;
	memset(&r, 0xff, sizeof r);
	if (query(call, name, &r, sizeof r) != sizeof r || !r.socket || !r.pcb ||
	    r.socket == r.pcb || r.family != AF_UNIX || r.info != 3 || r.protocol ||
	    r.linger || r.incomplete || r.timeout || r.mark || r.reserved ||
	    r.type != 2 || r.guard || r.offset || memcmp(r.stat, (char[136]){0}, sizeof r.stat)) exit(2);
	return r;
}

static void describe(const char *label, struct record r) {
	printf("%s type %d flags %x/%x state %x options %x queue %u/%u error %u peer %d",
	    label, r.kind, r.flags, r.status, r.state, r.options, r.queue, r.limit, r.error, !!r.peer);
	struct buffer b[] = {r.receive, r.send};
	for (int i = 0; i < 2; i++)
		printf(" [%u %u %u %u %u %x %u]", b[i].count, b[i].high, b[i].memory,
		    b[i].max, b[i].low, b[i].flags, b[i].timeout);
	putchar('\n');
}
