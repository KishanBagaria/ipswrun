// Sandbox extensions for a process by its audit token (sandbox_extension_issue_file_to_process):
// what the token says of the process it is for, which is told by its fields and never printed,
// since they are one Mac's numbers. It prints the same natively on a Mac as under ipswrun, as a
// user and as root (--root).
#include <errno.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

char *sandbox_extension_issue_file_to_process(const char *extension_class, const char *path, uint32_t flags, audit_token_t token);
char *sandbox_extension_issue_file_to_process_by_pid(const char *extension_class, const char *path, uint32_t flags, pid_t pid);
int __sandbox_ms(const char *policy, int call, void *arg);

// raw asks the sandbox itself for a token, with the flags, the pid and the version as given.
static char *raw(const char *class, const char *path, uint64_t flags, uint64_t pid, uint64_t version) {
	static char buffer[16368];
	uint64_t a[7] = {(uint64_t) class, 0, (uint64_t)path, flags, (uint64_t)buffer, pid, version};
	return __sandbox_ms("Sandbox", 5, a) ? NULL : strdup(buffer);
}

static char dir[64];

// shape tells a token by its fields: the first two as they are, then whether the next two are
// the pid and the version of the process asked for, and whether the rest is what a token for
// the caller says.
static void shape(const char *what, char *token, audit_token_t to) {
	if (!token) {
		printf("%s: none, %s\n", what, strerror(errno));
		return;
	}
	char *field[11], *rest = token;
	int n = 0;
	while (n < 11 && (field[n] = strsep(&rest, ";")))
		n++;
	if (n < 11 || !rest) {
		printf("%s: a token of %d fields\n", what, n + (rest != NULL));
		return;
	}
	char pid[16], version[16], device[16], number[32], path[128];
	struct stat st;
	stat(dir, &st);
	snprintf(pid, sizeof pid, "%08x", (int)to.val[5]);
	snprintf(version, sizeof version, "%08x", to.val[7]);
	snprintf(device, sizeof device, "%08x", st.st_dev);
	snprintf(number, sizeof number, "%016llx", (unsigned long long)st.st_ino);
	snprintf(path, sizeof path, "/private%s", dir);
	for (char *c = path; *c; c++)
		if (*c >= 'A' && *c <= 'Z')
			*c += 'a' - 'A';
	printf("%s: %s, %s; its pid %d, its version %d; the class \"%s\" of length %s; there %s; the directory's device and number %d %d; %s; its path %d\n", what, field[1], field[2], !strcmp(field[3], pid), !strcmp(field[4], version), field[6], field[5], field[7],
	       !strcmp(field[8], device), !strcmp(field[9], number), field[10], !strcmp(rest, path));
	free(token);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	snprintf(dir, sizeof dir, "/tmp/sandboxtoXXXXXX");
	if (!mkdtemp(dir))
		return 1;
	audit_token_t self, child;
	mach_msg_type_number_t n = TASK_AUDIT_TOKEN_COUNT;
	if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self, &n))
		return 1;
	int ready[2];
	pipe(ready);
	pid_t pid = fork();
	if (!pid) {
		close(ready[0]);
		mach_msg_type_number_t m = TASK_AUDIT_TOKEN_COUNT;
		task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&child, &m);
		write(ready[1], &child, sizeof child);
		pause();
		_exit(0);
	}
	close(ready[1]);
	if (read(ready[0], &child, sizeof child) != sizeof child)
		return 1;
	const char *class = "com.apple.sandbox.system-container";
	uint32_t flags[] = {0, 0x10000, 0x20000, 0x30000};
	for (int i = 0; i < 4; i++) {
		char what[64];
		snprintf(what, sizeof what, "for itself, flags %#x", flags[i]);
		shape(what, sandbox_extension_issue_file_to_process(class, dir, flags[i], self), self);
		snprintf(what, sizeof what, "for its child, flags %#x", flags[i]);
		shape(what, sandbox_extension_issue_file_to_process(class, dir, flags[i], child), child);
	}
	audit_token_t other = child;
	other.val[7]++;
	shape("for its child, of another version", sandbox_extension_issue_file_to_process(class, dir, 0x30000, other), other);

	// By its pid alone.
	shape("for itself by its pid", sandbox_extension_issue_file_to_process_by_pid(class, dir, 0, getpid()), self);
	shape("for its child by its pid", sandbox_extension_issue_file_to_process_by_pid(class, dir, 0, pid), child);
	shape("for its child by its pid, with a version that is not its", raw(class, dir, 0x10000, pid, child.val[7] + 1), child);
	shape("for its child by its pid, the flag 0x10 with it", raw(class, dir, 0x10010, pid, 0), child);
	shape("for its child by its pid, the flag 1 with it", raw(class, dir, 0x10001, pid, 0), child);
	shape("for its child, the flags 0x20000 as they are", raw(class, dir, 0x20000, pid, 0), child);
	audit_token_t nobody = {{0}};
	shape("for no pid", raw(class, dir, 0x10000, 0, 0), nobody);
	shape("for itself, the flag 0x20 alone", raw(class, dir, 0x20, 0, 0), nobody);
	shape("for itself, the flags 0x30", raw(class, dir, 0x30, 0, 0), nobody);
	shape("for its child, the flag 0x20 with those of a token for a process", raw(class, dir, 0x30020, pid, child.val[7]), child);
	shape("for its child by its pid, the flag 0x20 with it", raw(class, dir, 0x10020, pid, 0), child);
	nobody.val[5] = 99999;
	shape("for a pid no process has", raw(class, dir, 0x10000, 99999, 0), nobody);
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	rmdir(dir);
	return 0;
}
