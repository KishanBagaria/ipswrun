// The part of the kernel by which root's daemons say what serves the network
// (com.apple.net.netagent): registering an agent, changing it and taking it back, on a
// connection of one agent and on one of many, how often one is used, what the event sockets
// are told, the two counts, and an agent read back by its name through NECP. A user may not
// connect. It prints the same natively on a Mac as a user, and as root in a virtual Mac with SIP
// off (netagentsroot), as under ipswrun.
#pragma clang diagnostic ignored "-Wdeprecated-declarations" // syscall, for necp_open and necp_client_action
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/kern_event.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <sys/sysctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <uuid/uuid.h>
struct agent { uuid_t id; char domain[32], type[32], desc[128]; unsigned flags, size; unsigned char data[4200]; };
static int count(const char *n) { int v = -1; size_t l = sizeof v; sysctlbyname(n, &v, &l, 0, 0); return v; }
static int base, abase, events, necp;
static int session(void) {
	int s = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
	struct ctl_info i; memset(&i, 0, sizeof i); strlcpy(i.ctl_name, "com.apple.net.netagent", sizeof i.ctl_name); ioctl(s, CTLIOCGINFO, &i);
	struct sockaddr_ctl a = { sizeof a, AF_SYSTEM, AF_SYS_CONTROL, i.ctl_id, 0 };
	if (connect(s, (struct sockaddr *)&a, sizeof a) < 0) { printf("a user may not connect: errno %d\n", errno); exit(0); }
	return s;
}
static void counts(void) { printf("  registered %+d, active %+d\n", count("net.netagent.registered_count") - base, count("net.netagent.active_count") - abase); }
static uuid_t known[4];
static const char *who(const unsigned char *u) { static char b[8]; for (int i = 0; i < 4; i++) if (!uuid_compare(u, known[i])) { snprintf(b, sizeof b, "%c", 'A' + i); return b; } return "another"; }
static void told(void) {
	char b[256]; ssize_t n; int any = 0;
	usleep(100000);
	while ((n = recv(events, b, sizeof b, MSG_DONTWAIT)) > 0) {
		struct kern_event_msg *m = (void *)b;
		if (m->kev_subclass != 9) continue;
		const unsigned char *u = (void *)m->event_data;
		int ours = 0; for (int i = 0; i < 4; i++) if (!uuid_compare(u, known[i])) ours = 1;
		if (!ours) continue;
		printf("  told: event %u of %zd bytes, total_size %u, agent %s\n", m->event_code, n, m->total_size, who(u)); any = 1;
	}
	if (!any) printf("  told nothing\n");
}
static void opt(int s, const char *what, int o, const void *v, socklen_t l) {
	errno = 0; int r = setsockopt(s, SYSPROTO_CONTROL, o, v, l); printf("%s: %d (errno %d)\n", what, r, r < 0 ? errno : 0);
}
static void fill(struct agent *a, int which, const char *type, unsigned flags, unsigned size) {
	memset(a, 0, sizeof *a); uuid_copy(a->id, known[which]); strcpy(a->domain, "ipswrun.test"); strcpy(a->type, type); strcpy(a->desc, "a test"); a->flags = flags; a->size = size; memset(a->data, 0x5a, size);
}
static void copy(const char *what, int which, size_t room) {
	struct agent a; memset(&a, 0, sizeof a);
	errno = 0; long r = syscall(502, necp, 8, known[which], 16, &a, room);
	if (r < 0) printf("%s read with room for %zu: errno %d\n", what, room, errno);
	else printf("%s read with room for %zu: %ld, agent %s, %s/%s/%s, flags %#x, %u bytes of %#x\n", what, room, r, who(a.id), a.domain, a.type, a.desc, a.flags, a.size, a.data[0]);
}
int main(void) {
	for (int i = 0; i < 4; i++) uuid_generate(known[i]);
	base = count("net.netagent.registered_count"); abase = count("net.netagent.active_count");
	events = socket(PF_SYSTEM, SOCK_RAW, SYSPROTO_EVENT);
	struct kev_request q = { KEV_VENDOR_APPLE, KEV_NETWORK_CLASS, 9 }; ioctl(events, SIOCSKEVFILT, &q);
	necp = (int)syscall(501, 0);
	struct agent a; int s = session();
	printf("one agent to a connection:\n");
	copy("A before it is registered", 0, 216);
	fill(&a, 0, "one", 0, 0);
	opt(s, "register with no value", 1, 0, 0);
	opt(s, "register of 215 bytes", 1, &a, 215);
	opt(s, "register of 217 bytes with no data said", 1, &a, 217);
	a.size = 4097; opt(s, "register saying 4097 bytes of data", 1, &a, 216 + 4097);
	a.size = 8; opt(s, "register saying 8 bytes of data with 4", 1, &a, 220);
	fill(&a, 0, "one", 0, 0);
	opt(s, "use count set before any", 16, "\1\0\0\0\0\0\0\0", 8);
	opt(s, "update before any", 3, &a, 216);
	opt(s, "unregister before any", 2, 0, 0);
	opt(s, "register A", 1, &a, 216); counts(); told();
	copy("A", 0, 216); copy("A", 0, 215); copy("A", 0, 4000);
	opt(s, "register A again", 1, &a, 216);
	fill(&a, 1, "one", 0, 0); opt(s, "register B on the same connection", 1, &a, 216);
	opt(s, "session mode after an agent", 28, 0, 0);
	int s2 = session(); fill(&a, 0, "one", 0, 0); opt(s2, "register A on another connection", 1, &a, 216);
	fill(&a, 0, "one", 2, 16); opt(s, "update A to active with 16 bytes", 3, &a, 232); counts(); told(); copy("A", 0, 4000);
	opt(s, "update A the same", 3, &a, 232); told();
	fill(&a, 0, "two", 2, 16); opt(s, "update A to another type", 3, &a, 232);
	fill(&a, 1, "one", 2, 16); opt(s, "update with B's name", 3, &a, 232); copy("B", 1, 4000);
	unsigned long long n = 0; socklen_t l = 8; errno = 0; int r = getsockopt(s, SYSPROTO_CONTROL, 16, &n, &l); printf("use count: %d (errno %d), %llu in %u bytes\n", r, r < 0 ? errno : 0, n, l);
	n = 7; opt(s, "use count set to 7", 16, &n, 8); n = 0; l = 8; r = getsockopt(s, SYSPROTO_CONTROL, 16, &n, &l); printf("use count: %d (errno %d), %llu\n", r, r < 0 ? errno : 0, n);
	opt(s, "use count set in 4 bytes", 16, &n, 4);
	l = 4; errno = 0; r = getsockopt(s, SYSPROTO_CONTROL, 16, &n, &l); printf("use count read in 4 bytes: %d (errno %d)\n", r, r < 0 ? errno : 0);
	l = 8; errno = 0; r = getsockopt(s, SYSPROTO_CONTROL, 99, &n, &l); printf("an option there is none of read: %d (errno %d)\n", r, r < 0 ? errno : 0);
	opt(s, "an option there is none of set", 99, &n, 8);
	opt(s, "unregister all", 29, 0, 0); counts(); told(); copy("A", 0, 4000);
	opt(s, "register A again after that", 1, &a, 216) ; fill(&a, 0, "one", 2, 0); opt(s, "register A active", 1, &a, 216); counts(); told();
	opt(s, "unregister", 2, 0, 0); counts(); told();
	opt(s, "unregister again", 2, 0, 0); told();
	opt(s, "register A active once more", 1, &a, 216);
	close(s); usleep(100000); printf("the connection closed:\n"); counts(); told();
	printf("a session:\n");
	s = session();
	opt(s, "session mode", 28, 0, 0); opt(s, "session mode again", 28, 0, 0); opt(s, "session mode with a value", 28, &n, 8);
	fill(&a, 0, "one", 0, 0); opt(s, "register A", 1, &a, 216);
	fill(&a, 1, "two", 2, 4); opt(s, "register B, active", 1, &a, 220); counts(); told();
	opt(s, "session mode with agents", 28, 0, 0);
	fill(&a, 0, "one", 0, 0); opt(s, "register A again", 1, &a, 216);
	fill(&a, 2, "one", 0, 0); opt(s, "update C, not registered", 3, &a, 216);
	fill(&a, 1, "two", 0, 4); opt(s, "update B to not active", 3, &a, 220); counts(); told();
	opt(s, "unregister with no value", 2, 0, 0);
	opt(s, "unregister with 15 bytes", 2, known[0], 15);
	opt(s, "unregister C, not registered", 2, known[2], 16); told();
	unsigned char u[24]; memcpy(u, known[0], 16); memset(u + 16, 0, 8); l = 24; errno = 0; r = getsockopt(s, SYSPROTO_CONTROL, 16, u, &l); printf("use count of A: %d (errno %d), %llu\n", r, r < 0 ? errno : 0, *(unsigned long long *)(u + 16));
	l = 8; errno = 0; r = getsockopt(s, SYSPROTO_CONTROL, 16, u, &l); printf("use count with no name: %d (errno %d)\n", r, r < 0 ? errno : 0);
	memcpy(u, known[2], 16); l = 24; errno = 0; r = getsockopt(s, SYSPROTO_CONTROL, 16, u, &l); printf("use count of C: %d (errno %d)\n", r, r < 0 ? errno : 0);
	opt(s, "unregister A", 2, known[0], 16); counts(); told(); copy("A", 0, 4000); copy("B", 1, 4000);
	opt(s, "unregister all", 29, 0, 0); counts(); told();
	return 0;
}
