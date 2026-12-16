// Which names the sandbox has an operation for, asked of a process that is not confined
// (sandbox_check): one it has is allowed, one it has not is no argument. With and without the
// flag not to report.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int sandbox_check(pid_t, const char *, int, ...);

int main(void) {
	static const char *names[] = {"mach*", "mach-task*", "mach-task", "mach-task-name", "mach-task-read", "mach-task-inspect",
		"mach-task-special-port-get", "mach-task-special-port-set", "mach-task-exception-port-set", "mach-host-special-port-get",
		"process-info-dirtycontrol", "process-info-setcontrol", "process-info-rusage", "process-info-listpids",
		"process-info-codesignature", "device-microphone",
		// opendirectoryd asks one of who changes a user's record; the others are not.
		"opendirectory-user-modify", "opendirectory-user-read", "opendirectory-group-modify",
		// Any name that begins "forbidden-" is taken, whatever follows.
		"forbidden-remote-device-admin", "forbidden-tcc-manage", "forbidden-nonsense", "forbidden-", "forbidden-a b",
		"forbidden-file-read-data", "forbidden", "forbiddenx", "Forbidden-x", "xforbidden-x"};
	for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
		errno = 0;
		int plain = sandbox_check(getpid(), names[i], 0), failed = errno;
		errno = 0;
		int quiet = sandbox_check(getpid(), names[i], 0x40000000);
		printf("%s: %d (errno %d), and not to report: %d (errno %d)\n", names[i], plain, failed, quiet, errno);
	}
	// A name has room for 52 bytes, and "forbidden-" counts among them.
	char name[64];
	static const struct {
		const char *begins;
		int more;
	} lengths[] = {{"", 52}, {"", 53}, {"forbidden-", 42}, {"forbidden-", 43}};
	for (unsigned i = 0; i < sizeof lengths / sizeof *lengths; i++) {
		size_t n = strlen(lengths[i].begins);
		memcpy(name, lengths[i].begins, n);
		memset(name + n, 'a', lengths[i].more);
		name[n + lengths[i].more] = 0;
		errno = 0;
		int r = sandbox_check(getpid(), name, 0);
		printf("\"%s\" and %d more: %d (errno %d)", lengths[i].begins, lengths[i].more, r, errno);
		errno = 0;
		r = sandbox_check(getpid(), name, 1, "/etc");
		printf(", with a path: %d (errno %d)", r, errno);
		errno = 0;
		r = sandbox_check(99999, name, 0);
		printf(", of a process that is not: %d (errno %d)\n", r, errno);
	}
	errno = 0;
	int r = sandbox_check(getpid(), "forbidden-x", 1, "/nonexistent");
	printf("forbidden-x with a path that is not: %d (errno %d)\n", r, errno);
	errno = 0;
	r = sandbox_check(getpid(), "file-read-data", 1, "/nonexistent");
	printf("file-read-data with a path that is not: %d (errno %d)\n", r, errno);
	errno = 0;
	r = sandbox_check(getpid(), "no-such-operation", 1, "/nonexistent");
	printf("no-such-operation with a path that is not: %d (errno %d)\n", r, errno);
	return 0;
}
