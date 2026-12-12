// A named FIFO has one set of extended attributes for both ends and all
// its hard links. Keep the descriptors open across removal of both names.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

static const char name[] = "test.fifo";
static int r, w;

static int result(ssize_t rc) {
	return rc < 0 ? -errno : (int)rc;
}

static void readattrs(const char *label) {
	char buf[64] = {0}, names[1024] = {0};
	int size = result(fgetxattr(w, name, NULL, 0, 0, 0));
	int got = result(fgetxattr(w, name, buf, sizeof buf, 0, 0));
	int listed = result(flistxattr(r, names, sizeof names, 0));
	// The host may add other attributes such as com.apple.provenance.
	int found = 0;
	for (int i = 0; i < listed; i += strlen(names + i) + 1)
		found += !strcmp(names + i, name);
	printf("%s size %d get %d '%s' listed %d\n", label, size, got, buf, listed < 0 ? listed : found);
}

int main(void) {
	char dir[512], buf[64] = {0};
	snprintf(dir, sizeof dir, "%s/fifoattrs.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	umask(0);
	if (!mkdtemp(dir) || chdir(dir) || mkfifo("a", 0600)) return 1;
	r = open("a", O_RDONLY | O_NONBLOCK);
	w = open("a", O_WRONLY | O_NONBLOCK);
	if (r < 0 || w < 0) return 2;
	readattrs("empty");
	printf("set %d\n", result(fsetxattr(r, name, "one", 3, 0, XATTR_CREATE)));
	readattrs("linked");
	printf("path get %d\n", result(getxattr("a", name, buf, sizeof buf, 0, 0)));
	printf("null value %d\n", result(fsetxattr(w, name, NULL, 2, 0, 0)));
	printf("create again %d\n", result(fsetxattr(w, name, "two", 3, 0, XATTR_CREATE)));
	printf("short %d list %d\n", result(fgetxattr(r, name, buf, 2, 0, 0)), result(flistxattr(r, buf, 2, 0)));
	printf("nofollow %d %d %d %d\n",
	       result(fgetxattr(w, name, buf, sizeof buf, 0, XATTR_NOFOLLOW)),
	       result(flistxattr(w, buf, sizeof buf, XATTR_NOFOLLOW)),
	       result(fsetxattr(w, name, "no", 2, 0, XATTR_NOFOLLOW)),
	       result(fremovexattr(w, name, XATTR_NOFOLLOW)));
	if (link("a", "b") || unlink("a") || mkfifo("a", 0600)) return 3;
	struct stat st = {0};
	int mode = result(fchmod(r, 0640));
	int status = result(fstat(w, &st));
	printf("survivor chmod %d stat %d mode %o links %u\n", mode, status, st.st_mode & 07777, st.st_nlink);
	readattrs("survivor");
	printf("path replace %d\n", result(setxattr("b", name, "two", 3, 0, XATTR_REPLACE)));
	readattrs("replaced");
	if (fchmod(w, 0)) return 4;
	readattrs("denied");
	printf("write denied %d\n", result(fsetxattr(w, name, "no", 2, 0, 0)));
	if (fchmod(w, 0600) || unlink("b") || mkfifo("b", 0600)) return 5;
	readattrs("unlinked");
	if (fchmod(r, 0)) return 6;
	readattrs("detached denied");
	if (fchmod(r, 0600)) return 7;
	if (fstat(w, &st)) return 8;
	usleep(2000);
	printf("replace %d\n", result(fsetxattr(r, name, "new", 3, 0, XATTR_REPLACE)));
	struct stat changed;
	if (fstat(w, &changed)) return 9;
	printf("replace ctime %d\n", changed.st_ctime != st.st_ctime ||
	       changed.st_ctimespec.tv_nsec != st.st_ctimespec.tv_nsec);
	readattrs("changed");
	printf("new files %d %d\n", result(getxattr("a", name, buf, sizeof buf, 0, 0)), result(getxattr("b", name, buf, sizeof buf, 0, 0)));
	usleep(2000);
	printf("remove %d\n", result(fremovexattr(w, name, 0)));
	if (fstat(r, &st)) return 10;
	printf("remove ctime %d\n", changed.st_ctime != st.st_ctime ||
	       changed.st_ctimespec.tv_nsec != st.st_ctimespec.tv_nsec);
	readattrs("removed");
	printf("remove again %d\n", result(fremovexattr(r, name, 0)));
	close(w);
	close(r);
	unlink("a");
	unlink("b");
	chdir("/");
	return rmdir(dir) != 0;
}
