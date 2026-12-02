// personatoken measures which persona the process of an audit token has (persona request 10,
// kpersona_pidinfo_audit_token, which iOS's containermanagerd asks of its clients), for
// emulator/bsd.go. It is run natively, as a user and as root (root only in a virtual machine),
// not in ipswrun: what iOS answers, where every process is launched in a persona, was not
// measured, and ipswrun stops there.
//
//   clang -Wno-deprecated-declarations -o /tmp/personatoken tests/kernel/system/personatoken.c
//   /tmp/personatoken; sudo /tmp/personatoken
#include <errno.h>
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <signal.h>
#include <mach/mach_traps.h>
static int tokenOf(int pid, audit_token_t *t) { mach_port_t name; if (task_name_for_pid(mach_task_self(), pid, &name)) return 0; mach_msg_type_number_t n = TASK_AUDIT_TOKEN_COUNT; return task_info(name, TASK_AUDIT_TOKEN, (task_info_t)t, &n) == 0; }
static const char *e(long r) { static char t[8][40]; static int n; char *x = t[n++ % 8]; if (r < 0) snprintf(x, 40, "E%d", errno); else snprintf(x, 40, "%ld", r); return x; }
static long ask(void *info, void *token, size_t idlen) { size_t l = idlen; return syscall(494, 10, 0, info, token, &l, 0); }
int main(void) {
	audit_token_t self; mach_msg_type_number_t n = TASK_AUDIT_TOKEN_COUNT;
	task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self, &n);
	unsigned char info[512];
	printf("which persona, by audit token:");
	for (int version = 0; version < 4; version++) { memset(info, 0, sizeof info); *(unsigned *)info = version; printf(" of the process itself, told version %d: %s;", version, e(ask(info, &self, 8))); }
	audit_token_t stale = self; stale.val[7] += 1000; memset(info, 0, sizeof info); *(unsigned *)info = 2;
	printf(" of itself, of another execution: %s;", e(ask(info, &stale, 8)));
	audit_token_t l1 = self; l1.val[5] = 1; l1.val[7] = 1; printf(" of launchd: %s;", e(ask(info, &l1, 8)));
	audit_token_t none = self; none.val[5] = 999999; printf(" of no process: %s;", e(ask(info, &none, 8)));
	audit_token_t ff; memset(&ff, 0xff, sizeof ff); ff.val[5] = 0; printf(" of a token of all ones but pid 0: %s;", e(ask(info, &ff, 8)));
	printf(" with idlen 32: %s; with idlen 0: %s;", e(ask(info, &self, 32)), e(ask(info, &self, 0)));
	printf(" with nowhere to answer: %s; with no token: %s\n", e(ask(0, &self, 8)), e(ask(info, 0, 8)));
	int child = fork(); if (child == 0) { pause(); _exit(0); }
	audit_token_t c, l; memset(info, 0, sizeof info); *(unsigned *)info = 2;
	printf("live: uid %d;", getuid());
	if (tokenOf(child, &c)) { printf(" of its child: %s;", e(ask(info, &c, 8))); c.val[7] += 1000; printf(" of its child, of another execution: %s;", e(ask(info, &c, 8))); } else printf(" no token of its child;");
	if (tokenOf(1, &l)) printf(" of launchd: %s;", e(ask(info, &l, 8))); else printf(" no token of launchd;");
	printf(" of no process: %s\n", e(ask(info, &none, 8)));
	kill(child, SIGKILL);
	return 0;
}
