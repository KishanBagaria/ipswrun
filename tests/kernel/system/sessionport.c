// The port of an audit session, asked for by the session's number (audit_session_port): one's
// own for the asking, by its number or by -1, and the same right audit_session_self gives,
// counted once more each time; another's only for root (sessionportroot.c runs this as root).
// It prints the same on a Mac as under ipswrun; an iPhone's SDK has no such call.
#include <bsm/audit.h>
#include <bsm/audit_session.h>
#include <errno.h>
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static unsigned sends(mach_port_t name) {
	mach_port_urefs_t n = 0;
	return mach_port_get_refs(mach_task_self(), name, MACH_PORT_RIGHT_SEND, &n) ? 99 : n;
}

static mach_port_t ask(const char *what, au_asid_t asid, mach_port_t self) {
	mach_port_t port = 0x1234;
	int r = audit_session_port(asid, &port);
	if (r) {
		printf("%s: %s, and the name is %s\n", what, strerror(errno), port == 0x1234 ? "left as it was" : "written");
		return MACH_PORT_NULL;
	}
	mach_port_type_t type = 0;
	mach_port_type(mach_task_self(), port, &type);
	printf("%s: a right of type %#x, audit_session_self's %d, held %u times\n", what, type, port == self, sends(port));
	return port;
}

int main(void) {
	mach_port_t self = audit_session_self();
	if (self == MACH_PORT_NULL) {
		printf("audit_session_self: %s\n", strerror(errno));
		return 1;
	}
	printf("audit_session_self: a right held %u times\n", sends(self));
	auditinfo_addr_t own;
	memset(&own, 0, sizeof own);
	getaudit_addr(&own, sizeof own);
	ask("its own session by -1", -1, self);
	ask("its own session by its number", own.ai_asid, self);
	mach_port_t system = ask("the system's session", 100000, self);
	if (system != MACH_PORT_NULL)
		ask("the system's session again", 100000, system);
	ask("a session there is not", 0x7ffffff0, self);
	ask("session 0", 0, self);
	int r = audit_session_port(-1, NULL);
	printf("its own with nowhere to write the name: %s, held %u times\n", r ? strerror(errno) : "done", sends(self));
	r = audit_session_port(-1, (mach_port_t *)8);
	printf("its own with a bad place to write the name: %s, held %u times\n", r ? strerror(errno) : "done", sends(self));
	return 0;
}
