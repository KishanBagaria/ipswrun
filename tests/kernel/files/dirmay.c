// What is refused in a directory of the data volume that who asks may not write: nothing is
// made in it, removed from it or moved into or out of it, and what is there is still read.
// The directories are the system's own, as a Mac has them: /private/var/db is root's (0755),
// /private/var/run root's and the group daemon's (0775), /private/var/log/apache2 root's
// (0755) and empty. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static const char *said(int r) { return r < 0 ? strerror(errno) : "done"; }

static int made(const char *path, int flags) {
	int fd = open(path, flags, 0644);
	if (fd >= 0)
		close(fd);
	return fd;
}

static int bound(const char *path) {
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	snprintf(a.sun_path, sizeof a.sun_path, "%s", path);
	int s = socket(AF_UNIX, SOCK_STREAM, 0), r = bind(s, (struct sockaddr *)&a, sizeof a);
	close(s);
	return r;
}

int main(void) {
	char own[512], in[512], other[512];
	snprintf(own, sizeof own, "%s/dirmay.%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	close(open(own, O_WRONLY | O_CREAT, 0644));
	static const char *dirs[] = {"/private/var/db", "/private/var/run", "/private/var/log/apache2", "/var/db"};
	for (int i = 0; i < 4; i++) {
		struct stat st;
		if (stat(dirs[i], &st) < 0) {
			printf("%s: %s\n", dirs[i], strerror(errno));
			continue;
		}
		snprintf(in, sizeof in, "%s/dirmay.new", dirs[i]);
		snprintf(other, sizeof other, "%s/dirmay.other", dirs[i]);
		printf("%s (owner %d, group %d, mode %o): a file made: %s", dirs[i], st.st_uid, st.st_gid, st.st_mode & 07777, said(made(in, O_WRONLY | O_CREAT)));
		printf("; only if it is not there: %s", said(made(in, O_WRONLY | O_CREAT | O_EXCL)));
		printf("; one read that is not there: %s", said(made(in, O_RDONLY)));
		printf("; a directory: %s", said(mkdir(in, 0755)));
		printf("; a link by name: %s", said(symlink("nowhere", in)));
		printf("; another name for a file: %s", said(link(own, in)));
		printf("; a named pipe: %s", said(mkfifo(in, 0644)));
		printf("; a socket's name: %s", said(bound(in)));
		printf("; a file moved in: %s", said(rename(own, in)));
		printf("; one that is not there moved within: %s", said(rename(in, other)));
		printf("; and removed: %s", said(unlink(in)));
		printf("; as a directory: %s", said(rmdir(in)));
		printf("; the directory itself to write: %s; to read: %s; may be written: %s; searched: %s\n", said(made(dirs[i], O_WRONLY)), said(made(dirs[i], O_RDONLY)),
		       said(access(dirs[i], W_OK)), said(access(dirs[i], X_OK)));
	}
	// What is there in such a directory: not removed, not moved, not moved over.
	static const char *there[] = {"/private/var/db/BootCache.data", "/private/var/db/QuickTimePlayerVersion.plist", "/private/var/log/apache2"};
	for (int i = 0; i < 3; i++) {
		struct stat st;
		if (lstat(there[i], &st) < 0) {
			printf("%s: %s\n", there[i], strerror(errno));
			continue;
		}
		snprintf(other, sizeof other, "%s.dirmay", there[i]);
		printf("%s (owner %d, mode %o): removed: %s", there[i], st.st_uid, st.st_mode & 07777, said(unlink(there[i])));
		printf("; as a directory: %s", said(rmdir(there[i])));
		printf("; moved within: %s", said(rename(there[i], other)));
		printf("; moved out: %s", said(rename(there[i], own)));
		printf("; one's own moved over it: %s", said(rename(own, there[i])));
		printf("; made if it is not there: %s", said(made(there[i], O_RDONLY | O_CREAT)));
		printf("; only if it is not: %s\n", said(made(there[i], O_RDONLY | O_CREAT | O_EXCL)));
	}
	unlink(own);
	return 0;
}
