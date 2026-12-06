// Skywalk's nexus controller (__nexus_open, 503), the providers registered on it (__nexus_register,
// 504, and __nexus_deregister, 505) and the instances made of them (__nexus_create, 506, and
// __nexus_destroy, 507), as identityservicesd uses them as it starts (Network's nw_nexus_create, for
// its channels to its clients): their arguments checked, a controller given to anyone, a pipe for
// users registered only by a program entitled to, and the bounds the kernel puts on what is asked of
// one. Signed with identityservicesd's entitlements of Skywalk (nexus.entitlements), and measured so
// in a virtual Mac with SIP off; without them, every registration is refused as not permitted
// (EPERM) but a pipe for the kernel's and one of no type (EINVAL), and no instance is made.
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

struct nxctl_init {
	uint32_t version, align;
	uint64_t guard;
};
struct nxprov_params { // xnu's bsd/skywalk/nexus/os_nexus_private.h
	char name[64];
	uint32_t namelen, type, md_type, md_subtype, flags, format, tx_rings, rx_rings, tx_slots, rx_slots, buf_size, meta_size, stats_size, pipes,
	    extensions, mhints, ifindex, flowadv_max, qmap, capabilities, nexusadv_size, max_frags, reject_on_close, large_buf_size;
} __attribute__((aligned(64)));
struct nxprov_reg {
	uint32_t version, requested;
	struct nxprov_params params;
};
enum { USER_PIPE, KERNEL_PIPE, NET_IF, FLOW_SWITCH }; // nexus_type_t

static void said(const char *what, long r) {
	if (r < 0) printf("%s: E%d\n", what, errno);
	else printf("%s: %ld\n", what, r);
}

enum { // nxpreg_requested: which of the parameters are asked for, the rest being the kernel's own
	TX_RINGS = 1 << 0, RX_RINGS = 1 << 1, TX_SLOTS = 1 << 2, RX_SLOTS = 1 << 3, BUF_SIZE = 1 << 4, STATS_SIZE = 1 << 6, PIPES = 1 << 8,
	MHINTS = 1 << 10, FLOWADV_MAX = 1 << 11, CAPABILITIES = 1 << 15, NEXUSADV_SIZE = 1 << 16, USER_CHANNEL = 1 << 18, MAX_FRAGS = 1 << 19, LARGE_BUF_SIZE = 1 << 21,
};

static struct nxprov_reg registration(uint32_t version, const char *name, uint32_t namelen, uint32_t type) {
	struct nxprov_reg r;
	memset(&r, 0, sizeof r);
	r.version = version;
	strncpy(r.params.name, name, sizeof r.params.name - 1);
	r.params.namelen = namelen;
	r.params.type = type;
	return r;
}

static long reg(int ctl, uint32_t version, const char *name, uint32_t namelen, uint32_t type, unsigned char uuid[16]) {
	struct nxprov_reg r = registration(version, name, namelen, type);
	return syscall(504, ctl, &r, sizeof r, uuid, 16);
}

// A pipe for users registered with one parameter asked for, and deregistered again if it was.
static void asked(int ctl, const char *what, uint32_t requested, void (^set)(struct nxprov_params *)) {
	struct nxprov_reg r = registration(1, "ipswrun", 7, USER_PIPE);
	r.requested = requested;
	set(&r.params);
	unsigned char uuid[16] = {0};
	long ok = syscall(504, ctl, &r, sizeof r, uuid, 16);
	said(what, ok);
	if (!ok) syscall(505, ctl, uuid, 16);
}
#define ASKED(what, requested, body) asked(ctl, what, requested, ^(struct nxprov_params *p) { body; })

int main(void) {
	setvbuf(stdout, 0, _IONBF, 0);
	printf("sizes: init %zu, registration %zu\n", sizeof(struct nxctl_init), sizeof(struct nxprov_reg));
	struct nxctl_init init = {1, 0, 0};
	said("open, no init", syscall(503, NULL, sizeof init));
	said("open, init too short", syscall(503, &init, sizeof init - 1));
	said("open, init not there", syscall(503, (void *)8, sizeof init));
	init.version = 2;
	said("open, version 2", syscall(503, &init, sizeof init));
	init.version = 1;
	int ctl = (int)syscall(503, &init, sizeof init);
	if (ctl < 0) printf("open: E%d\n", errno);
	else {
		printf("open: a descriptor; close-on-exec %s; guard %s\n", fcntl(ctl, F_GETFD) & FD_CLOEXEC ? "set" : "clear",
		       init.guard >> 32 == 0x534b4e58 ? "ends NX SK" : init.guard ? "another" : "none");
		char byte;
		struct stat st;
		said("read from it", read(ctl, &byte, 1));
		said("written to", syscall(SYS_guarded_write_np, ctl, &init.guard, &byte, 1));
		said("its status", fstat(ctl, &st));
		said("seeked", lseek(ctl, 0, SEEK_CUR));
	}

	int pipes[2];
	pipe(pipes);
	unsigned char uuid[16] = {0};
	struct nxprov_reg r = {0};
	said("register, no registration", syscall(504, -1, NULL, sizeof r, uuid, 16));
	said("register, registration too short", syscall(504, -1, &r, sizeof r - 1, uuid, 16));
	said("register, no room for the UUID", syscall(504, -1, &r, sizeof r, NULL, 16));
	said("register, version 2", reg(-1, 2, "ipswrun", 7, USER_PIPE, uuid));
	said("register, no name", reg(-1, 1, "ipswrun", 0, USER_PIPE, uuid));
	said("register, a name too long", reg(-1, 1, "ipswrun", 65, USER_PIPE, uuid));
	said("register, on no descriptor", reg(-1, 1, "ipswrun", 7, USER_PIPE, uuid));
	said("register, on a pipe", reg(pipes[0], 1, "ipswrun", 7, USER_PIPE, uuid));
	if (ctl >= 0) {
		said("register, a pipe for the kernel", reg(ctl, 1, "ipswrun", 7, KERNEL_PIPE, uuid));
		said("register, a switch of flows", reg(ctl, 1, "ipswrun", 7, FLOW_SWITCH, uuid));
		said("register, a network interface", reg(ctl, 1, "ipswrun", 7, NET_IF, uuid));
		said("register, of type 4", reg(ctl, 1, "ipswrun", 7, 4, uuid));
		long ok = reg(ctl, 1, "ipswrun", 7, USER_PIPE, uuid);
		said("register, a pipe for users", ok);
		int zero = 1;
		for (int i = 0; i < 16; i++) zero &= !uuid[i];
		if (!ok) printf("its UUID: %s, version %d\n", zero ? "none" : "given", uuid[6] >> 4);
		unsigned char again[16] = {0};
		long okAgain = reg(ctl, 1, "ipswrun", 7, USER_PIPE, again);
		said("register, the same name again", okAgain);
		if (!okAgain) printf("its UUID: %s\n", memcmp(again, uuid, 16) ? "another" : "the same");

		// What is asked of it: each within the kernel's bounds, or not.
		ASKED("asked 2 rings each way", TX_RINGS | RX_RINGS, p->tx_rings = p->rx_rings = 2);
		ASKED("asked 2 rings out and 3 in", TX_RINGS | RX_RINGS, (p->tx_rings = 2, p->rx_rings = 3));
		ASKED("asked 2 rings out only", TX_RINGS, p->tx_rings = 2);
		ASKED("asked 8 rings each way", TX_RINGS | RX_RINGS, p->tx_rings = p->rx_rings = 8);
		ASKED("asked 9 rings each way", TX_RINGS | RX_RINGS, p->tx_rings = p->rx_rings = 9);
		ASKED("asked no rings", TX_RINGS | RX_RINGS, p->tx_rings = p->rx_rings = 0);
		ASKED("asked 4096 slots each way", TX_SLOTS | RX_SLOTS, p->tx_slots = p->rx_slots = 4096);
		ASKED("asked 4097 slots out", TX_SLOTS, p->tx_slots = 4097);
		ASKED("asked 1 slot in", RX_SLOTS, p->rx_slots = 1);
		ASKED("asked 4097 slots, not saying so", 0, p->tx_slots = 4097);
		ASKED("asked buffers of 16384", BUF_SIZE, p->buf_size = 16384);
		ASKED("asked buffers of 16385", BUF_SIZE, p->buf_size = 16385);
		ASKED("asked buffers of 512", BUF_SIZE, p->buf_size = 512);
		ASKED("asked large buffers of 1", LARGE_BUF_SIZE, p->large_buf_size = 1);
		ASKED("asked statistics of 16384", STATS_SIZE, p->stats_size = 16384);
		ASKED("asked statistics of 16385", STATS_SIZE, p->stats_size = 16385);
		ASKED("asked 65536 flow advisories", FLOWADV_MAX, p->flowadv_max = 65536);
		ASKED("asked 65537 flow advisories", FLOWADV_MAX, p->flowadv_max = 65537);
		ASKED("asked nexus advisories of 16385", NEXUSADV_SIZE, p->nexusadv_size = 16385);
		ASKED("asked 64 pipes", PIPES, p->pipes = 64);
		ASKED("asked 65 pipes", PIPES, p->pipes = 65);
		ASKED("asked hints 0xe", MHINTS, p->mhints = 0xe);
		ASKED("asked hints 0x10", MHINTS, p->mhints = 0x10);
		ASKED("asked capabilities 0x4", CAPABILITIES, p->capabilities = 4);
		ASKED("asked capabilities 0x5", CAPABILITIES, p->capabilities = 5);
		ASKED("asked capabilities 0", CAPABILITIES, p->capabilities = 0);
		ASKED("asked 2 fragments", MAX_FRAGS, p->max_frags = 2);
		ASKED("asked every flag", 0, p->flags = ~0u);
		ASKED("asked no channels of users", USER_CHANNEL, p->flags = 0);
		ASKED("asked channels of users", USER_CHANNEL, p->flags = 2);

		// An instance of it.
		unsigned char nx[16] = {0}, none[16] = {0};
		said("instance, no UUID for it", syscall(506, ctl, uuid, 16, NULL, 16));
		said("instance, its UUID too short", syscall(506, ctl, uuid, 16, nx, 15));
		said("instance, the provider's UUID too short", syscall(506, ctl, uuid, 15, nx, 16));
		said("instance, of no provider", syscall(506, ctl, none, 16, nx, 16));
		said("instance, of one not registered", syscall(506, ctl, (unsigned char[16]){1}, 16, nx, 16));
		said("instance, on a pipe", syscall(506, pipes[0], uuid, 16, nx, 16));
		long made = syscall(506, ctl, uuid, 16, nx, 16);
		said("instance", made);
		if (!made) printf("its UUID: %s\n", memcmp(nx, none, 16) ? "given" : "none");
		said("instance, destroyed", syscall(507, ctl, nx, 16));
		said("instance, destroyed again", syscall(507, ctl, nx, 16));
		said("instance, destroying none", syscall(507, ctl, none, 16));
		said("instance, destroyed with no UUID", syscall(507, ctl, NULL, 16));
		made = syscall(506, ctl, uuid, 16, nx, 16);
		said("another instance", made);

		said("deregister", syscall(505, ctl, uuid, 16));
		said("deregister, again", syscall(505, ctl, uuid, 16));
		said("instance, destroyed with its provider gone", syscall(507, ctl, nx, 16));
		said("instance, of the provider gone", syscall(506, ctl, uuid, 16, nx, 16));
		said("deregister, no UUID", syscall(505, ctl, none, 16));
		said("deregister, UUID too short", syscall(505, ctl, uuid, 15));
		said("deregister, the other", syscall(505, ctl, again, 16));
		said("guarded close", syscall(SYS_guarded_close_np, ctl, &init.guard));
		said("register, on the closed descriptor", reg(ctl, 1, "ipswrun", 7, USER_PIPE, uuid));
	}
	said("deregister, on a pipe", syscall(505, pipes[0], uuid, 16));
	said("deregister, on no descriptor", syscall(505, -1, uuid, 16));
	return 0;
}
