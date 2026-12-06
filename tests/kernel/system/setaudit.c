// A process putting itself in an audit session (setaudit_addr, which loginwindow and what
// else makes a session for a user calls by the Security framework): what a user is refused,
// and, as root, a session of a new number, of a number asked for and of one that is there,
// what of a session may be changed once it is said, and who is in it after.
//
//   ipswrun --root latest tests/kernel/system/setaudit.c
#include <bsm/audit.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static au_asid_t before;

static const char *which(au_asid_t asid) {
	static char text[64];
	if (asid == before) {
		return "the one it began in";
	}
	if (asid >= 100000) {
		return "one of the kernel's numbering";
	}
	snprintf(text, sizeof text, "%d", asid);
	return text;
}

static void said(const char *what) {
	auditinfo_addr_t info;
	memset(&info, 0x55, sizeof info);
	int r = getaudit_addr(&info, sizeof info);
	if (r) {
		printf("  %s: not said, %s\n", what, strerror(errno));
		return;
	}
	if (info.ai_asid == before) {
		printf("  %s: the session it began in\n", what);
		return;
	}
	printf("  %s: user %d, masks %#x %#x, terminal %#x of kind %u at %#x %#x %#x %#x, session %s, flags %#llx\n", what, (int)info.ai_auid,
	    info.ai_mask.am_success, info.ai_mask.am_failure, (unsigned)info.ai_termid.at_port, info.ai_termid.at_type, info.ai_termid.at_addr[0],
	    info.ai_termid.at_addr[1], info.ai_termid.at_addr[2], info.ai_termid.at_addr[3], which(info.ai_asid), (unsigned long long)info.ai_flags);
}

static auditinfo_addr_t plain(au_asid_t asid) {
	auditinfo_addr_t info;
	memset(&info, 0, sizeof info);
	info.ai_auid = AU_DEFAUDITID;
	info.ai_termid.at_type = AU_IPv4;
	info.ai_asid = asid;
	return info;
}

static au_asid_t set(const char *what, auditinfo_addr_t info, int length) {
	au_asid_t asked = info.ai_asid;
	errno = 0;
	int r = setaudit_addr(&info, length);
	printf("%s: %d, %s", what, r, r ? strerror(errno) : "set");
	if (!r && info.ai_asid != asked) {
		printf(", and told its session is %s", which(info.ai_asid));
	}
	printf("\n");
	return info.ai_asid;
}

// apart runs a step in a copy of the process, so that the next begins where this one did.
static void apart(void (*step)(void)) {
	fflush(stdout);
	pid_t pid = fork();
	if (pid == 0) {
		step();
		fflush(stdout);
		_exit(0);
	}
	int status;
	waitpid(pid, &status, 0);
	if (status) {
		printf("a step ended %#x\n", status);
	}
}

static void fresh(void) {
	au_asid_t made = set("a session of a new number", plain(AU_ASSIGN_ASID), sizeof(auditinfo_addr_t));
	said("it is in");
	fflush(stdout);
	if (fork() == 0) {
		said("its copy is in");
		fflush(stdout);
		_exit(0);
	}
	wait(NULL);
	auditinfo_addr_t info = plain(made);
	info.ai_auid = 501;
	set("the same session, its user said", info, sizeof info);
	said("it is in");
	info.ai_auid = 502;
	set("the same, another user", info, sizeof info);
	info.ai_auid = AU_DEFAUDITID;
	set("the same, no user again", info, sizeof info);
	info.ai_auid = 501;
	info.ai_termid.at_port = 0x3000002;
	set("the same, a terminal said", info, sizeof info);
	said("it is in");
	info.ai_termid.at_port = 0x3000003;
	set("the same, another terminal", info, sizeof info);
	info.ai_termid.at_port = 0x3000002;
	info.ai_mask.am_success = 0x10;
	info.ai_mask.am_failure = 0x20;
	set("the same, masks said", info, sizeof info);
	said("it is in");
	fflush(stdout);
	if (fork() == 0) {
		said("its copy is in");
		auditinfo_addr_t other = plain(made);
		other.ai_auid = 501;
		other.ai_termid.at_port = 0x3000002;
		set("its copy, the same session with no masks", other, sizeof other);
		said("its copy is in");
		fflush(stdout);
		_exit(0);
	}
	wait(NULL);
	said("it is in, its copy gone");
	static const uint64_t flags[] = {0x1, 0x10, 0x20, 0x1000, 0x2000, 0x4000, 0x8000, 0x100000000, 0};
	for (size_t i = 0; i < sizeof flags / sizeof *flags; i++) {
		info.ai_flags = flags[i];
		char what[64];
		snprintf(what, sizeof what, "the same, the flags %#llx", (unsigned long long)flags[i]);
		set(what, info, sizeof info);
		said("it is in");
	}
}

static void numbered(void) {
	set("a session of the number 4322", plain(4322), sizeof(auditinfo_addr_t));
	said("it is in");
	fflush(stdout);
	if (fork() == 0) {
		set("its copy, a session of its own", plain(AU_ASSIGN_ASID), sizeof(auditinfo_addr_t));
		said("its copy is in");
		auditinfo_addr_t back = plain(4322);
		back.ai_auid = 77;
		set("its copy, back to 4322 with a user said", back, sizeof back);
		said("its copy is in");
		fflush(stdout);
		_exit(0);
	}
	wait(NULL);
	said("it is in, its copy gone");
}

static void again(void) {
	set("a session of the number 4322 once nothing is in it", plain(4322), sizeof(auditinfo_addr_t));
	said("it is in");
	auditinfo_addr_t info = plain(AU_DEFAUDITSID);
	info.ai_auid = 9;
	info.ai_flags = 0x6030;
	info.ai_termid.at_type = AU_IPv6;
	info.ai_termid.at_addr[3] = 7;
	set("a session of no number, of a user, flags and a terminal of the newer kind", info, sizeof info);
	said("it is in");
	set("a session by 36 bytes of the 48", plain(AU_ASSIGN_ASID), 36);
	said("it is in");
	set("a session by 44 bytes", plain(AU_ASSIGN_ASID), 44);
	said("it is in");
	set("a session by 64 bytes", plain(AU_ASSIGN_ASID), 64);
}

int main(void) {
	auditinfo_addr_t info;
	if (getaudit_addr(&info, sizeof info)) {
		printf("no session said: %s\n", strerror(errno));
		return 1;
	}
	before = info.ai_asid;
	errno = 0;
	int r = setaudit_addr(NULL, sizeof info);
	printf("from nowhere: %d, %s\n", r, strerror(errno));
	set("in no bytes", plain(AU_ASSIGN_ASID), 0);
	set("in 4 bytes", plain(AU_ASSIGN_ASID), 4);
	auditinfo_addr_t odd = plain(AU_ASSIGN_ASID);
	odd.ai_termid.at_type = 6;
	set("a terminal of no kind there is", odd, sizeof odd);
	if (getuid() != 0) {
		set("a session of a new number, by a user", plain(AU_ASSIGN_ASID), sizeof info);
		set("the session it is in, by a user", info, sizeof info);
		return 0;
	}
	apart(fresh);
	apart(numbered);
	apart(again);
	said("at the end it is in");
	return 0;
}
