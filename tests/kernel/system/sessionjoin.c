// Putting oneself in an audit session by its port (audit_session_join): one's own session by
// the right audit_session_self gives, which is not used up, and a name that is no right to a
// session's port, which is EINVAL. Joining another's session takes a right to its port, which
// only root is given (audit_session_port), and is not here. It prints the same on a Mac as
// under ipswrun; an iPhone's SDK has no such call.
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

static void join(const char *what, mach_port_t port, au_asid_t own) {
	errno = 0;
	au_asid_t r = audit_session_join(port);
	int e = errno;
	auditinfo_addr_t now;
	memset(&now, 0, sizeof now);
	getaudit_addr(&now, sizeof now);
	printf("%s: %s, %s, and it is in %s\n", what,
	    r == own ? "its own session's number" : r == (au_asid_t)-1 ? "-1" : "another number",
	    e ? strerror(e) : "no error", now.ai_asid == own ? "its own session still" : "another session");
}

int main(void) {
	mach_port_t self = audit_session_self();
	if (self == MACH_PORT_NULL) {
		printf("audit_session_self: %s\n", strerror(errno));
		return 1;
	}
	auditinfo_addr_t own;
	memset(&own, 0, sizeof own);
	getaudit_addr(&own, sizeof own);
	join("its own session", self, own.ai_asid);
	printf("the right is held %u times after\n", sends(self));
	join("its own session again", self, own.ai_asid);
	join("no port", MACH_PORT_NULL, own.ai_asid);
	join("a dead name", MACH_PORT_DEAD, own.ai_asid);
	join("its task's port", mach_task_self(), own.ai_asid);
	printf("the task's port is held %u times after\n", sends(mach_task_self()) > 1);
	mach_port_t mine = MACH_PORT_NULL;
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mine);
	join("a port of its own with no right to send", mine, own.ai_asid);
	mach_port_insert_right(mach_task_self(), mine, mine, MACH_MSG_TYPE_MAKE_SEND);
	join("a port of its own with one", mine, own.ai_asid);
	join("a name that is none", 0x7ffff03, own.ai_asid);
	return 0;
}
