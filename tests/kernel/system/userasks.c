// Four calls a user's program is mostly refused, and how: chroot (root's alone), auditon (the audit system's
// settings), work_interval_ctl (a thread's work as intervals the scheduler is told of) and
// coalition_info (what a group of processes has used). Each is asked, as a user, of every
// way the kernel's source has it answer before it would do anything, in the source's order:
// what is refused for who asks, what for how it is asked, and what is read first. Nothing is
// set: the audit session's flags are asked for and never given. It prints the same natively on
// a Mac as under ipswrun.
#include <bsm/audit.h>
#include <errno.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static const char *said(long r) {
	static char text[8][48];
	static int next;
	char *t = text[next++ & 7];
	if (r < 0)
		snprintf(t, 48, "%s", strerror(errno));
	else
		snprintf(t, 48, "%ld", r);
	return t;
}

#define BAD ((void *)0x10) // where nothing is mapped

static long auditon_(int cmd, void *data, int length) { return syscall(351, cmd, data, length); }
static long work(unsigned op, uint64_t id, void *arg, size_t len) { return syscall(499, op, id, arg, len); }
static long coalition(unsigned flavor, uint64_t *cid, void *buffer, size_t *size) { return syscall(459, flavor, cid, buffer, size); }

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	unsigned char data[64];

	// auditon: every command, with something to read and with nowhere to read from.
	printf("auditon, by its command, with 56 bytes of nothing and then with nowhere to read 8 from:\n");
	for (int cmd = 0; cmd <= 46; cmd++) {
		memset(data, 0, sizeof data);
		if (cmd == A_SETSFLAGS) { // never given: it would set the session's flags
			printf("  %d: not given; %s\n", cmd, said(auditon_(cmd, BAD, 8)));
			continue;
		}
		printf("  %d: %s; %s\n", cmd, said(auditon_(cmd, data, 56)), said(auditon_(cmd, BAD, 8)));
	}
	printf("auditon of no length: %s; of 57 bytes: %s; of less than none: %s\n", said(auditon_(A_GETPOLICY, data, 0)), said(auditon_(A_GETPOLICY, data, 57)), said(auditon_(A_GETPOLICY, data, -1)));
	struct auditinfo_addr own;
	memset(&own, 0, sizeof own);
	printf("the session a process is in: %s\n", said(getaudit_addr(&own, sizeof own)));
	uint64_t flags = ~0ull;
	long r = auditon_(A_GETSFLAGS, &flags, sizeof flags);
	printf("the session's flags: %s, those getaudit_addr says: %d; asked in 4 bytes: %s; in 16: %s\n", said(r), flags == own.ai_flags, said(auditon_(A_GETSFLAGS, &flags, 4)), said(auditon_(A_GETSFLAGS, data, 16)));
	for (int length = 40; length <= 56; length += 8) {
		struct auditinfo_addr asked;
		memset(data, 0, sizeof data);
		memset(&asked, 0, sizeof asked);
		asked.ai_asid = own.ai_asid;
		memcpy(data, &asked, sizeof asked);
		r = auditon_(A_GETSINFO_ADDR, data, length);
		memcpy(&asked, data, sizeof asked);
		printf("a session by its number, in %d bytes (the record is %zu): %s", length, sizeof asked, said(r));
		if (!r) printf("; its user the same: %d, its flags: %d, its terminal: %d; the masks all set: %d", asked.ai_auid == own.ai_auid, asked.ai_flags == own.ai_flags, !memcmp(&asked.ai_termid, &own.ai_termid, sizeof own.ai_termid), asked.ai_mask.am_success == ~0u && asked.ai_mask.am_failure == ~0u);
		printf("\n");
	}
	struct auditinfo_addr none;
	memset(&none, 0, sizeof none);
	none.ai_asid = 0x7ffffff0;
	printf("a session there is not: %s\n", said(auditon_(A_GETSINFO_ADDR, &none, sizeof none)));

	// work_interval_ctl
	unsigned char params[64], name[64] = "an interval";
	uint64_t self = mach_task_self();
	memset(params, 0, sizeof params);
	printf("work_interval_ctl, operations there are not:");
	static const unsigned no[] = {0, 1, 6, 7, 8, 12, 100};
	for (int i = 0; i < 7; i++) printf(" %u: %s;", no[i], said(work(no[i], 0, NULL, 0)));
	printf("\n");
	printf("to make one: with nothing %s; with a number already %s; in too few bytes %s; from nowhere %s; as a user %s\n", said(work(4, 0, NULL, 48)), said(work(4, 5, params, 48)), said(work(4, 0, params, 8)), said(work(4, 0, BAD, 48)), said(work(4, 0, params, 48)));
	printf("its flags: with nowhere for them %s; in too few bytes %s; of no port %s; of a port that is none %s; of a number that is no port %s\n", said(work(9, self, NULL, 48)), said(work(9, self, params, 8)), said(work(9, 0, params, 48)), said(work(9, self, params, 48)), said(work(9, 0x12345, params, 48)));
	printf("its name: with none %s; in too few bytes %s; of no port %s; from nowhere %s; of a port that is none %s\n", said(work(10, self, NULL, 32)), said(work(10, self, name, 31)), said(work(10, 0, name, 32)), said(work(10, self, BAD, 32)), said(work(10, self, name, 32)));
	printf("its workload: with nothing %s; in too few bytes %s; of no port %s; from nowhere %s; of a port that is none %s\n", said(work(11, self, NULL, 64)), said(work(11, self, params, 4)), said(work(11, 0, params, 64)), said(work(11, self, BAD, 64)), said(work(11, self, params, 64)));
	printf("to end one: with something beside %s; of none %s; of one there is not %s\n", said(work(2, 5, params, 0)), said(work(2, 0, NULL, 0)), said(work(2, 0x12345, NULL, 0)));
	printf("to tell of one: with nothing %s; of none %s; in too few bytes %s; from nowhere %s; of one there is not %s\n", said(work(3, 5, NULL, 64)), said(work(3, 0, params, 64)), said(work(3, 5, params, 8)), said(work(3, 5, BAD, 64)), said(work(3, 5, params, 64)));
	printf("to join one: with something beside %s; none, which is to leave %s, and with a length %s; a number that is no port %s; a port that is none %s\n", said(work(5, 0, params, 0)), said(work(5, 0, NULL, 0)), said(work(5, 0, NULL, 8)), said(work(5, 0x12345, NULL, 0)), said(work(5, self, NULL, 0)));

	// coalition_info
	uint64_t cid = 0x7ffffff0, first = 1;
	size_t size = 0, some = 8;
	printf("coalition_info with nowhere to read which from: %s; of one there is not: %s, and by a flavour there is not: %s\n", said(coalition(1, NULL, data, &size)), said(coalition(1, &cid, data, &size)), said(coalition(99, &cid, data, &size)));
	printf("of the first, with nowhere to read how much from: %s; by a flavour there is not: %s; what it used, in no bytes: %s, and to nowhere in none: %s, and to nowhere in 8: %s\n", said(coalition(1, &first, data, NULL)), said(coalition(99, &first, data, &size)), said(coalition(1, &first, data, &size)), said(coalition(1, &first, NULL, &size)), said(coalition(1, &first, NULL, &some)));

	// chroot: refused before its path is read.
	printf("chroot to /: %s; to no directory: %s; to a file: %s; to no name: %s; from nowhere to read a path: %s\n", said(chroot("/")), said(chroot("/no-such-directory")), said(chroot("/etc/passwd")), said(chroot("")), said(chroot(BAD)));
	return 0;
}
