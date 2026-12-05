// What root is told of the audit's sessions: its own, as a user that became root has it, and
// the one launchd and the system's daemons are in, each by its number. Root is told a session's
// masks as they are, which on a Mac that audits nothing is none, where a user is told all of
// it (userasks.c). Run as root; it prints the same on a Mac (by sudo) as under ipswrun.
#include <bsm/audit.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void show(const char *what, auditinfo_addr_t *i) {
	printf("%s: its user is root's or nobody's %d, nobody's %d; masks %#x %#x; a terminal of kind %u; made as the first %d\n", what, i->ai_auid == 0 || (int)i->ai_auid == -1, (int)i->ai_auid == -1,
	       i->ai_mask.am_success, i->ai_mask.am_failure, i->ai_termid.at_type, (int)(i->ai_flags & 1));
}

int main(void) {
	auditinfo_addr_t own, asked;
	memset(&own, 0, sizeof own);
	if (getaudit_addr(&own, sizeof own)) {
		printf("getaudit_addr: %s\n", strerror(errno));
		return 1;
	}
	show("root's own session", &own);
	memset(&asked, 0, sizeof asked);
	asked.ai_asid = own.ai_asid;
	int r = auditon(A_GETSINFO_ADDR, &asked, sizeof asked);
	printf("asked for by its number: %s, the same %d\n", r ? strerror(errno) : "done", !r && !memcmp(&own, &asked, sizeof own));
	memset(&asked, 0, sizeof asked);
	asked.ai_asid = 100000;
	r = auditon(A_GETSINFO_ADDR, &asked, sizeof asked);
	if (r)
		printf("the system's session: %s\n", strerror(errno));
	else
		show("the system's session", &asked), printf("its number %d, its terminal %#x, its flags %#llx, another than root's own %d\n", asked.ai_asid, (unsigned)asked.ai_termid.at_port, (unsigned long long)asked.ai_flags, asked.ai_asid != own.ai_asid);
	memset(&asked, 0, sizeof asked);
	asked.ai_asid = 0x7ffffff0;
	r = auditon(A_GETSINFO_ADDR, &asked, sizeof asked);
	printf("a session there is not: %s\n", r ? strerror(errno) : "done");
	uint64_t flags = 0;
	r = auditon(A_GETSFLAGS, &flags, sizeof flags);
	printf("its own session's flags: %s, as getaudit_addr says %d\n", r ? strerror(errno) : "done", flags == own.ai_flags);
	return 0;
}
