// The tokens root's daemons give the kernel for an agent of the network to hand to its clients
// (com.apple.net.netagent): tokens added and flushed, how many are left, and the count below
// which the agent is to be asked for more, on a connection of one agent and on one of many. A
// user may not connect; run with --root, it prints what root in a virtual Mac with SIP off does.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <unistd.h>
#include <uuid/uuid.h>

struct agent { uuid_t id; char domain[32], type[32], desc[128]; unsigned flags, size; };
static uuid_t known[3];

static int session(void) {
	int s = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
	struct ctl_info i;
	memset(&i, 0, sizeof i);
	strlcpy(i.ctl_name, "com.apple.net.netagent", sizeof i.ctl_name);
	ioctl(s, CTLIOCGINFO, &i);
	struct sockaddr_ctl a = {sizeof a, AF_SYSTEM, AF_SYS_CONTROL, i.ctl_id, 0};
	if (connect(s, (struct sockaddr *)&a, sizeof a) < 0) {
		printf("a user may not connect: errno %d\n", errno);
		exit(0);
	}
	return s;
}

static void set(int s, const char *what, int o, const void *v, socklen_t l) {
	errno = 0;
	int r = setsockopt(s, SYSPROTO_CONTROL, o, v, l);
	printf("%s: %d (errno %d)\n", what, r, r < 0 ? errno : 0);
}

// get reads an option into room bytes, the first named bytes of which name an agent.
static void get(int s, const char *what, int o, const unsigned char *name, socklen_t named, socklen_t room) {
	unsigned char v[64];
	memset(v, 0xee, sizeof v);
	if (name) memcpy(v, name, named);
	socklen_t l = room;
	errno = 0;
	int r = getsockopt(s, SYSPROTO_CONTROL, o, v, &l);
	printf("%s: %d (errno %d)", what, r, r < 0 ? errno : 0);
	if (r == 0) {
		unsigned n;
		memcpy(&n, v + named, 4);
		printf(", %u in %u bytes", n, l);
	}
	printf("\n");
}

static void reg(int s, const char *what, int which) {
	struct agent a;
	memset(&a, 0, sizeof a);
	uuid_copy(a.id, known[which]);
	strcpy(a.domain, "ipswrun.test");
	strcpy(a.type, "tokens");
	strcpy(a.desc, "a test");
	set(s, what, 1, &a, sizeof a);
}

int main(void) {
	for (int i = 0; i < 3; i++) uuid_generate(known[i]);
	static unsigned char bytes[16 + 4200];
	memset(bytes, 0x5a, sizeof bytes);
	unsigned n;
	int s = session();
	printf("one agent to a connection:\n");
	get(s, "tokens left before any agent", 23, 0, 0, 4);
	get(s, "low water before any agent", 24, 0, 0, 4);
	set(s, "a token before any agent", 21, bytes, 8);
	set(s, "flush before any agent", 22, 0, 0);
	n = 5; set(s, "low water set before any agent", 24, &n, 4);
	reg(s, "register A", 0);
	get(s, "tokens left", 23, 0, 0, 4);
	get(s, "tokens left read in 8 bytes", 23, 0, 0, 8);
	get(s, "tokens left read in 2 bytes", 23, 0, 0, 2);
	get(s, "low water", 24, 0, 0, 4);
	get(s, "low water read in 8 bytes", 24, 0, 0, 8);
	n = 5; set(s, "low water set to 5", 24, &n, 4);
	set(s, "low water set in 8 bytes", 24, bytes, 8);
	set(s, "low water set with no value", 24, 0, 0);
	get(s, "low water", 24, 0, 0, 4);
	set(s, "a token of 8 bytes", 21, bytes, 8);
	set(s, "a token of no bytes", 21, bytes, 0);
	set(s, "a token with no value", 21, 0, 0);
	set(s, "a token of 4096 bytes", 21, bytes, 4096);
	set(s, "a token of 4097 bytes", 21, bytes, 4097);
	get(s, "tokens left", 23, 0, 0, 4);
	int refused = -1;
	for (int i = 0; i < 300 && refused < 0; i++) {
		if (setsockopt(s, SYSPROTO_CONTROL, 21, bytes, 4) < 0) refused = errno;
	}
	printf("tokens until one is refused: errno %d\n", refused);
	get(s, "tokens left", 23, 0, 0, 4);
	set(s, "flush with a value", 22, bytes, 8);
	get(s, "tokens left", 23, 0, 0, 4);
	set(s, "a token of 8 bytes", 21, bytes, 8);
	set(s, "flush", 22, 0, 0);
	get(s, "tokens left", 23, 0, 0, 4);
	get(s, "low water after a flush", 24, 0, 0, 4);
	set(s, "a token of 8 bytes", 21, bytes, 8);
	set(s, "unregister", 2, 0, 0);
	get(s, "tokens left with no agent", 23, 0, 0, 4);
	reg(s, "register A again", 0);
	get(s, "tokens left", 23, 0, 0, 4);
	get(s, "low water", 24, 0, 0, 4);
	close(s);

	printf("a session:\n");
	s = session();
	set(s, "session mode", 28, 0, 0);
	get(s, "tokens left of A before it is registered", 23, known[0], 16, 20);
	reg(s, "register A", 0);
	reg(s, "register B", 1);
	get(s, "tokens left of A", 23, known[0], 16, 20);
	get(s, "tokens left in 4 bytes", 23, 0, 0, 4);
	get(s, "tokens left of A in 24 bytes", 23, known[0], 16, 24);
	get(s, "tokens left of C, not registered", 23, known[2], 16, 20);
	get(s, "low water of A", 24, known[0], 16, 20);
	get(s, "low water in 4 bytes", 24, 0, 0, 4);
	memcpy(bytes, known[0], 16);
	set(s, "a token of 8 bytes for A", 21, bytes, 24);
	set(s, "a token of no bytes for A", 21, bytes, 16);
	set(s, "a token with 15 bytes of a name", 21, bytes, 15);
	set(s, "a token of 4096 bytes for A", 21, bytes, 16 + 4096);
	set(s, "a token of 4097 bytes for A", 21, bytes, 16 + 4097);
	get(s, "tokens left of A", 23, known[0], 16, 20);
	get(s, "tokens left of B", 23, known[1], 16, 20);
	n = 3; memcpy(bytes + 16, &n, 4);
	set(s, "low water of A set to 3", 24, bytes, 20);
	set(s, "low water set in 4 bytes", 24, &n, 4);
	get(s, "low water of A", 24, known[0], 16, 20);
	get(s, "low water of B", 24, known[1], 16, 20);
	memcpy(bytes, known[2], 16);
	set(s, "a token for C, not registered", 21, bytes, 24);
	set(s, "low water of C, not registered", 24, bytes, 20);
	set(s, "flush of C, not registered", 22, bytes, 16);
	set(s, "flush with no name", 22, 0, 0);
	set(s, "flush with 15 bytes of a name", 22, known[0], 15);
	set(s, "flush with a name and more", 22, bytes, 20);
	set(s, "flush of B", 22, known[1], 16);
	get(s, "tokens left of A", 23, known[0], 16, 20);
	set(s, "flush of A", 22, known[0], 16);
	get(s, "tokens left of A", 23, known[0], 16, 20);
	return 0;
}
