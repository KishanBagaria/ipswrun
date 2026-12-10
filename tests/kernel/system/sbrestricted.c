// Whether the sandbox lets a process that is not confined write what a file holds
// (sandbox_check of file-write-data, by path): not where the file is one the system's integrity
// protection keeps (SF_RESTRICTED), which is how a path is known to be the system's own
// (rootless_check_trusted). Reading is allowed of each.
#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

int sandbox_check(pid_t, const char *, int, ...);

int main(void) {
	static const char *paths[] = {"/System", "/System/Library", "/System/Library/Extensions", "/System/Library/CoreServices/SystemVersion.plist",
		"/bin/ls", "/usr/bin/true", "/usr/local", "/Library", "/Library/Preferences", "/private/tmp", "/private/var",
		"/private/etc/hosts", "/Applications", "/Users", "/", "/dev/null", "/System/Library/nonesuch"};
	for (unsigned i = 0; i < sizeof paths / sizeof *paths; i++) {
		struct stat st;
		int there = lstat(paths[i], &st) == 0;
		errno = 0;
		int write = sandbox_check(getpid(), "file-write-data", 1, paths[i]), failed = errno;
		errno = 0;
		int ofFirst = sandbox_check(1, "file-write-data", 1, paths[i]);
		errno = 0;
		int read = sandbox_check(getpid(), "file-read-data", 1, paths[i]);
		printf("%s (%s): file-write-data %d (errno %d), of launchd %d, file-read-data %d\n", paths[i],
			!there ? "not there" : st.st_flags & SF_RESTRICTED ? "restricted" : "not restricted", write, failed, ofFirst, read);
	}
	return 0;
}
