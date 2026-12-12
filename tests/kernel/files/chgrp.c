// Exercise owner changes on a private, non-executable temporary file.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static void show(const char *label, int result, int fd, gid_t gid) {
	int e = result < 0 ? errno : 0;
	struct stat st;
	if (fstat(fd, &st)) exit(2);
	printf("%s: %d errno %d expected group %d mode %o\n", label, result, e,
	    st.st_gid == gid, st.st_mode & 07777);
}

int main(void) {
	if (geteuid() == 0) {
		gid_t groups[] = {20, 80};
		if (setgroups(2, groups) || setuid(501)) return 1;
	}
	char path[1024];
	snprintf(path, sizeof path, "%s/chgrp.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	int fd = mkstemp(path);
	if (fd < 0) return 2;
	gid_t groups[64];
	int n = getgroups(64, groups);
	struct stat st;
	if (n < 2 || fstat(fd, &st)) return 3;
	gid_t other = groups[1];
	for (int i = 1; i < n; ++i) {
		if (groups[i] != getegid() && groups[i] != st.st_gid) {
			other = groups[i];
			break;
		}
	}
	show("member", fchown(fd, -1, other), fd, other);
	show("outside", chown(path, -1, 2147483646), fd, other);
	show("primary", chown(path, getuid(), getegid()), fd, getegid());
	show("set bits", fchmod(fd, 06600), fd, getegid());
	show("repeat", fchown(fd, -1, getegid()), fd, getegid());
	show("set again", fchmod(fd, 06600), fd, getegid());
	show("change", chown(path, -1, other), fd, other);
	unlink(path);
	close(fd);
	return 0;
}
