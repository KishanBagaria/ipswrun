// What the kernel says of a process's code signature (csops) and of the audit session it is in
// (getaudit_addr), of this program, which the linker signed and nobody else, and of two of the
// system's own: /bin/cat, which has no entitlements, and /usr/bin/plutil, which has some.
// Shortcuts' framework asserts that its program is one of the system's own as it is loaded, and
// LaunchServices asks for the audit session. It prints the same natively on a Mac (macOS 27.2.1,
// as a user, at a terminal of a login at the screen) as under ipswrun with that release; before
// macOS 27 plutil had no entitlements, and the last lines say so.
#include <bsm/audit.h>
#include <errno.h>
#include <libproc.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
extern char **environ;

// asked makes one request of a size and says how it went and how much was written.
static int asked(pid_t pid, int op, uint8_t *b, size_t size) {
	memset(b, 0xee, 4096);
	errno = 0;
	int r = csops(pid, op, b, size), e = r ? errno : 0, n = 0;
	for (int k = 0; k < 4096; k++)
		if (b[k] != 0xee) n = k + 1;
	printf("  operation %d with room for %zu: %d, errno %d, wrote %d\n", op, size, r, e, n);
	return n;
}

// signature reads the region of its executable that the code signature's load command gives,
// of the slice the process runs.
static uint8_t *signature(pid_t pid, uint32_t *size) {
	char path[PROC_PIDPATHINFO_MAXSIZE];
	uint64_t slice = 0;
	if (proc_pidpath(pid ? pid : getpid(), path, sizeof path) <= 0 || csops(pid, 6, &slice, sizeof slice)) return NULL;
	FILE *f = fopen(path, "r");
	if (!f) return NULL;
	struct mach_header_64 h;
	uint8_t *found = NULL;
	if (fseeko(f, slice, SEEK_SET) == 0 && fread(&h, sizeof h, 1, f) == 1) {
		uint8_t *commands = malloc(h.sizeofcmds);
		if (fread(commands, h.sizeofcmds, 1, f) == 1)
			for (uint32_t k = 0, at = 0; k < h.ncmds; k++, at += ((struct load_command *)(commands + at))->cmdsize) {
				struct linkedit_data_command *c = (struct linkedit_data_command *)(commands + at);
				if (c->cmd != LC_CODE_SIGNATURE) continue;
				found = malloc(c->datasize);
				*size = c->datasize;
				if (fseeko(f, slice + c->dataoff, SEEK_SET) || fread(found, c->datasize, 1, f) != 1) found = NULL;
			}
		free(commands);
	}
	fclose(f);
	return found;
}

// What every one of the system's own programs is said to be, of 1,001 asked: the rest of what
// is said of one differs from program to program.
#define OWN 0x26010b01

static void said(const char *what, pid_t pid, uint32_t of) {
	uint8_t b[4096];
	uint32_t flags = 0xdeadbeef;
	errno = 0;
	int r = csops(pid, 0, &flags, sizeof flags);
	printf("%s: status %d, errno %d, flags %#x of %#x\n", what, r, r ? errno : 0, flags & of, of);
	// The hash of its code directory, which is 20 bytes and has to be asked for as such.
	asked(pid, 5, b, 8);
	asked(pid, 5, b, 20);
	asked(pid, 5, b, 4096);
	// The name it was signed under, under a header of its length.
	asked(pid, 11, b, 4);
	if (asked(pid, 11, b, 8) == 8) printf("    a length of %d\n", b[7]);
	if (asked(pid, 11, b, 4096) > 8) printf("    %s\n", (char *)b + 8);
	// Its team, of which it has none.
	asked(pid, 14, b, 4);
	asked(pid, 14, b, 8);
	asked(pid, 14, b, 4096);
	// What vouches for its signature.
	if (asked(pid, 17, b, 0) == 4) printf("    category %d\n", b[0]);
	if (asked(pid, 17, b, 4) == 4) printf("    category %d\n", b[0]);
	// Its entitlements, as a property list and as DER.
	if (asked(pid, 7, b, 8) == 8) printf("    a header of %02x %02x %02x %02x\n", b[0], b[1], b[2], b[3]);
	if (asked(pid, 16, b, 8) == 8) printf("    a header of %02x %02x %02x %02x\n", b[0], b[1], b[2], b[3]);
	// The signature itself, all of the region its file gives it, under no header of its own.
	asked(pid, 10, b, 4);
	if (asked(pid, 10, b, 8) == 8) {
		uint32_t length = (uint32_t)b[4] << 24 | b[5] << 16 | b[6] << 8 | b[7], size = 0;
		uint8_t *all = malloc(length + 1), *file = signature(pid, &size);
		all[length] = 0xee;
		errno = 0;
		int r = csops(pid, 10, all, length + 1);
		printf("    a header of %02x %02x %02x %02x; with room for all of it: %d, errno %d, nothing past it: %d, the file's: %d\n", b[0], b[1], b[2], b[3], r, r ? errno : 0,
		       all[length] == 0xee, file && size == length && memcmp(file, all, length) == 0);
		free(all);
		free(file);
	}
}

// started runs a program that waits to read what it is never sent, and asks of it.
static void started(const char *path, char *argument) {
	pid_t pid;
	int ends[2];
	char *argv[] = {(char *)path, argument, "-", NULL};
	posix_spawn_file_actions_t files;
	pipe(ends);
	posix_spawn_file_actions_init(&files);
	posix_spawn_file_actions_adddup2(&files, ends[0], 0);
	posix_spawn_file_actions_addclose(&files, ends[1]);
	int r = posix_spawn(&pid, path, &files, NULL, argv, environ);
	if (r) {
		printf("%s: not started, %d\n", path, r);
		return;
	}
	said(path, pid, OWN);
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	close(ends[0]);
	close(ends[1]);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	auditinfo_addr_t a;
	audit_token_t token;
	mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
	task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&token, &count);
	memset(&a, 0xee, sizeof a);
	int r = getaudit_addr(&a, sizeof a);
	printf("getaudit_addr of %zu bytes: %d, errno %d\n", sizeof a, r, r ? errno : 0);
	printf("  the user audited is this one: %d; masks %#x and %#x; a terminal of port %#x, type %u, address %x %x %x %x; the session is the one its token names: %d; flags %#llx\n",
	       a.ai_auid == getuid(), a.ai_mask.am_success, a.ai_mask.am_failure, a.ai_termid.at_port, a.ai_termid.at_type, a.ai_termid.at_addr[0], a.ai_termid.at_addr[1],
	       a.ai_termid.at_addr[2], a.ai_termid.at_addr[3], (uint32_t)a.ai_asid == token.val[6], a.ai_flags);
	memset(&a, 0xee, sizeof a);
	r = getaudit_addr(&a, 8);
	printf("getaudit_addr of 8 bytes: %d, errno %d; the user audited is this one: %d; the first mask %#x; the second is untouched: %d\n", r, r ? errno : 0, a.ai_auid == getuid(),
	       a.ai_mask.am_success, a.ai_mask.am_failure == 0xeeeeeeee);
	r = getaudit_addr(NULL, sizeof a);
	printf("getaudit_addr of nowhere: %d, errno %d\n", r, r ? errno : 0);

	said("this program", getpid(), ~0u);
	said("this program, as process 0", 0, ~0u);
	started("/bin/cat", "-u");
	started("/usr/bin/plutil", "-p");
	uint32_t flags = 0;
	errno = 0;
	r = csops(99999, 0, &flags, sizeof flags);
	printf("a process there is none of: %d, errno %d\n", r, r ? errno : 0);
	return 0;
}
