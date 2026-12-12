// A FIFO descriptor refers to the same vnode across rename and unlink.
// Compare both ends and make sure reused names are left alone.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

static struct stat original, previous;
static int r, w;

static void check(const char *label, int result, const char *path) {
	int error = result < 0 ? errno : 0;
	struct stat a = {0}, b = {0}, named = {0};
	int ok = fstat(r, &a) == 0 && fstat(w, &b) == 0;
	printf("%s errno %d same %d owner %d links %u mode %o path %o\n", label, error,
	       ok && S_ISFIFO(a.st_mode) && a.st_ino == original.st_ino &&
	       b.st_ino == a.st_ino && a.st_mode == b.st_mode,
	       a.st_uid == original.st_uid && a.st_gid == original.st_gid,
	       a.st_nlink, a.st_mode & 07777, stat(path, &named) ? 0 : named.st_mode & 07777);
}

static long long ns(struct timespec t) {
	return t.tv_sec * 1000000000LL + t.tv_nsec;
}

static void detached(const char *label, int result) {
	check(label, result, "b");
	struct stat now;
	if (fstat(w, &now)) exit(8);
	printf("ctime advanced %d unchanged %d mtime unchanged %d\n",
	       ns(now.st_ctimespec) > ns(previous.st_ctimespec),
	       ns(now.st_ctimespec) == ns(previous.st_ctimespec),
	       ns(now.st_mtimespec) == ns(previous.st_mtimespec));
	previous = now;
	usleep(2000);
}

int main(void) {
	char dir[512];
	snprintf(dir, sizeof dir, "%s/fifometa.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	umask(0);
	if (!mkdtemp(dir) || chdir(dir) || mkfifo("a", 0600)) return 1;
	if (symlink("a", "link")) return 5;
	r = open("link", O_RDONLY | O_NONBLOCK);
	if (unlink("link")) return 6;
	if (fchmod(r, 0600)) return 7;
	w = open("a", O_WRONLY | O_NONBLOCK);
	int d = dup(w);
	if (r < 0 || d < 0 || fstat(r, &original)) return 2;
	check("reader", fchmod(r, 07640), "a");
	check("no change", fchown(w, -1, -1), "a");
	check("owner", fchown(d, getuid(), -1), "a");
	check("denied", fchown(w, getuid()+1, -1), "a");
	check("duplicate", fchmod(d, 02620), "a");
	check("group", fchown(r, -1, original.st_gid), "a");
	if (rename("a", "b") || mkfifo("a", 0600)) return 3;
	check("renamed", fchmod(w, 0610), "a");
	check("new name", fchown(r, getuid(), -1), "b");
	if (chmod("b", 0641) || fstat(r, &previous)) return 4;
	usleep(2000);
	if (unlink("b") || mkfifo("b", 0600)) return 4;
	detached("unlinked", 0);
	detached("detached", fchmod(r, 07611));
	detached("same mode", fchmod(r, 01611));
	detached("detached denied", fchown(w, getuid()+1, -1));
	detached("detached owner", fchown(w, getuid(), -1));
	detached("detached group", fchown(w, -1, original.st_gid));
	detached("detached no change", fchown(w, -1, -1));
	close(d);
	close(w);
	close(r);
	unlink("a");
	unlink("b");
	chdir("/");
	return rmdir(dir) != 0;
}
