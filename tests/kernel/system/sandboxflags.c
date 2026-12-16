// A sandbox extension's token for a file issued with the flags iconservicesagent gives one for
// the icons' cache (0x42): with none, 0x2, 0x40 and both, for a process by its audit token too,
// of a file of one's own, a folder of the data volume, a file of the system volume and one that
// is not there: how many fields the token has, whether the file is there, and its storage class,
// which 0x40 leaves out (00). Its signature, flags, the file's device and number and its path are
// not printed, being this machine's. It prints the same on a Mac as under ipswrun.
#include <bsm/libbsm.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char *sandbox_extension_issue_file(const char *extension_class, const char *path, uint32_t flags);
extern char *sandbox_extension_issue_file_to_process(const char *extension_class, const char *path, uint32_t flags, audit_token_t);

static void say(const char *what, uint32_t flags, char *token) {
	if (!token) {
		printf("%s, flags %#x: none (%s)\n", what, flags, strerror(errno));
		return;
	}
	// Fields: 0 the signature, 1 00, 2-4 flags and whom it is for, 5 the class's length, 6 the
	// class, 7 whether it is there, 8 the device, 9 the file's number, 10 the storage class, 11 the path.
	char *fields[16] = {0};
	int count = 0;
	for (char *part = strtok(token, ";"); part && count < 16; part = strtok(NULL, ";"))
		fields[count++] = part;
	printf("%s, flags %#x: %d fields; there %s; storage class %s\n", what, flags, count, count > 7 ? fields[7] : "?",
	       count > 10 ? fields[10] : "?");
	free(token);
}

int main(void) {
	char own[1024];
	snprintf(own, sizeof own, "%s/sandboxflags-file", getenv("HOME"));
	close(open(own, O_CREAT | O_WRONLY, 0644));
	const char *paths[][2] = {
	    {"a file of one's own", own},
	    {"/private/tmp", "/private/tmp"},
	    {"a file of the system volume", "/System/Library/CoreServices/SystemVersion.plist"},
	    {"a file that is not there", "/private/tmp/sandboxflags-nonesuch"},
	};
	static const uint32_t flags[] = {0, 0x2, 0x40, 0x42};
	for (unsigned i = 0; i < sizeof paths / sizeof *paths; i++)
		for (unsigned j = 0; j < sizeof flags / sizeof *flags; j++) {
			errno = 0;
			say(paths[i][0], flags[j], sandbox_extension_issue_file("com.apple.app-sandbox.read", paths[i][1], flags[j]));
		}
	audit_token_t self;
	mach_msg_type_number_t n = TASK_AUDIT_TOKEN_COUNT;
	task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self, &n);
	for (unsigned j = 0; j < sizeof flags / sizeof *flags; j++) {
		errno = 0;
		say("/private/tmp, for itself by its audit token", flags[j],
		    sandbox_extension_issue_file_to_process("com.apple.app-sandbox.read", "/private/tmp", flags[j], self));
	}
	unlink(own);
	return 0;
}
