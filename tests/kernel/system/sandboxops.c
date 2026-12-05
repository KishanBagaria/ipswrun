// Which names the sandbox has an operation for, asked of a process that is not confined
// (sandbox_check): one it has is allowed, one it has not is no argument. With and without the
// flag not to report.
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

int sandbox_check(pid_t, const char *, int, ...);

int main(void) {
	static const char *names[] = {"mach*", "mach-task*", "mach-task", "mach-task-name", "mach-task-read", "mach-task-inspect",
		"mach-task-special-port-get", "mach-task-special-port-set", "mach-task-exception-port-set", "mach-host-special-port-get",
		"process-info-dirtycontrol", "process-info-setcontrol", "process-info-rusage", "process-info-listpids",
		"process-info-codesignature"};
	for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
		errno = 0;
		int plain = sandbox_check(getpid(), names[i], 0), failed = errno;
		errno = 0;
		int quiet = sandbox_check(getpid(), names[i], 0x40000000);
		printf("%s: %d (errno %d), and not to report: %d (errno %d)\n", names[i], plain, failed, quiet, errno);
	}
	return 0;
}
