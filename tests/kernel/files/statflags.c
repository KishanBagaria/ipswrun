// fstatat's flags: AT_FDONLY, of what a descriptor has open with the path left unread, and
// AT_REALDEV, which says of a file of a Mac's system volume that it is on that volume and not on
// the device the system and data volumes are one of; with links and steps up refused
// (AT_SYMLINK_NOFOLLOW_ANY, AT_RESOLVE_BENEATH), and a flag there is none of. mds stats the
// volumes it indexes so.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef AT_SYMLINK_NOFOLLOW_ANY
#define AT_SYMLINK_NOFOLLOW_ANY 0x800
#endif
#ifndef AT_RESOLVE_BENEATH
#define AT_RESOLVE_BENEATH 0x2000
#endif
#ifndef AT_REALDEV
#define AT_REALDEV 0x200
#endif
#ifndef AT_FDONLY
#define AT_FDONLY 0x400
#endif
static int sysfs, datafs, prefs, devfs;
static const char *dev(dev_t d) {
	if (d == (dev_t)devfs) return "devices' file system";
	if (d == (dev_t)sysfs) return "system volume";
	if (d == (dev_t)datafs) return "data volume";
	if (d == (dev_t)prefs) return "preboot volume";
	return "other";
}
static void t(const char *what, int fd, const char *path, int flags) {
	struct stat st; memset(&st, 0, sizeof st);
	errno = 0;
	int r = fstatat(fd, path, &st, flags);
	if (r) printf("%s: -1 errno %d\n", what, errno);
	else printf("%s: dev of the %s, mode %o\n", what, dev(st.st_dev), st.st_mode & S_IFMT);
}
// fstatat as it was, with the old struct stat, whose st_mode is after a 32-bit st_ino.
static void old(const char *what, int fd, const char *path, int flags) {
	unsigned char b[512];
	memset(b, 0, sizeof b);
	errno = 0;
	int r = syscall(SYS_fstatat, fd, path, b, flags);
	int32_t d;
	uint16_t m;
	memcpy(&d, b, 4);
	memcpy(&m, b + 8, 2);
	if (r) printf("old fstatat, %s: -1 errno %d\n", what, errno);
	else printf("old fstatat, %s: dev of the %s, mode %o\n", what, dev(d), m & S_IFMT);
}
int main(void) {
	struct statfs s; statfs("/", &s); sysfs = s.f_fsid.val[0];
	statfs("/System/Volumes/Data", &s); datafs = s.f_fsid.val[0];
	statfs("/System/Volumes/Preboot", &s); prefs = s.f_fsid.val[0];
	struct stat ds; stat("/dev/null", &ds); devfs = ds.st_dev;
	int root = open("/", O_RDONLY), data = open("/System/Volumes/Data", O_RDONLY), dyld = open("/usr/lib/dyld", O_RDONLY);
	int home = open("/Users", O_RDONLY), pre = open("/System/Volumes/Preboot", O_RDONLY), devnull = open("/dev/null", O_RDONLY);
	int p[2]; pipe(p); int so = socket(AF_UNIX, SOCK_STREAM, 0);
	int flagsv[] = {0, AT_REALDEV, AT_FDONLY, AT_FDONLY | AT_REALDEV};
	const char *fn[] = {"none", "realdev", "fdonly", "fdonly|realdev"};
	for (int i = 0; i < 4; i++) {
		char w[100];
		int f = flagsv[i];
		if (!(f & AT_FDONLY)) {
			snprintf(w, 100, "%s, path /", fn[i]); t(w, AT_FDCWD, "/", f);
			snprintf(w, 100, "%s, path /usr/lib/dyld", fn[i]); t(w, AT_FDCWD, "/usr/lib/dyld", f);
			snprintf(w, 100, "%s, path /Users", fn[i]); t(w, AT_FDCWD, "/Users", f);
			snprintf(w, 100, "%s, path data", fn[i]); t(w, AT_FDCWD, "/System/Volumes/Data", f);
			continue;
		}
		snprintf(w, 100, "%s, /", fn[i]); t(w, root, NULL, f);
		snprintf(w, 100, "%s, data", fn[i]); t(w, data, NULL, f);
		snprintf(w, 100, "%s, dyld", fn[i]); t(w, dyld, NULL, f);
		snprintf(w, 100, "%s, /Users", fn[i]); t(w, home, NULL, f);
		snprintf(w, 100, "%s, preboot", fn[i]); t(w, pre, NULL, f);
		snprintf(w, 100, "%s, /dev/null", fn[i]); t(w, devnull, NULL, f);
		snprintf(w, 100, "%s, a path not there given", fn[i]); t(w, root, "/nothing/here", f);
		snprintf(w, 100, "%s, a pipe", fn[i]); t(w, p[0], NULL, f);
		snprintf(w, 100, "%s, a socket", fn[i]); t(w, so, NULL, f);
		snprintf(w, 100, "%s, no descriptor", fn[i]); t(w, 999, NULL, f);
		snprintf(w, 100, "%s, AT_FDCWD", fn[i]); t(w, AT_FDCWD, NULL, f);
	}
	t("an unknown flag", AT_FDCWD, "/", 0x1000);

	char dir[200], sub[256], file[300], link[256];
	snprintf(dir, sizeof dir, "%s/statflags.%d", getenv("HOME") ? getenv("HOME") : "/tmp", getpid());
	snprintf(sub, sizeof sub, "%s/d", dir); snprintf(file, sizeof file, "%s/d/f", dir); snprintf(link, sizeof link, "%s/l", dir);
	mkdir(dir, 0755); mkdir(sub, 0755); close(open(file, O_CREAT | O_WRONLY, 0644)); symlink("d", link);
	int dfd = open(dir, O_RDONLY), subfd = open(sub, O_RDONLY);
	t("no links: through a link", dfd, "l/f", AT_SYMLINK_NOFOLLOW_ANY);
	t("no links: a link last", dfd, "l", AT_SYMLINK_NOFOLLOW_ANY);
	t("no links: none in the way", dfd, "d/f", AT_SYMLINK_NOFOLLOW_ANY);
	t("no links, real device: a file of the home", dfd, "d/f", AT_SYMLINK_NOFOLLOW_ANY | AT_REALDEV);
	t("not following: a link last", dfd, "l", AT_SYMLINK_NOFOLLOW);
	t("beneath: a step up", subfd, "../d/f", AT_RESOLVE_BENEATH);
	t("beneath: from the root", subfd, "/usr/lib/dyld", AT_RESOLVE_BENEATH);
	t("beneath: within", dfd, "d/f", AT_RESOLVE_BENEATH);
	t("beneath: through a link within", dfd, "l/f", AT_RESOLVE_BENEATH);
	t("real device: /etc, a link to the data volume", AT_FDCWD, "/etc", AT_REALDEV);
	t("real device, not following: /etc", AT_FDCWD, "/etc", AT_REALDEV | AT_SYMLINK_NOFOLLOW);
	t("real device: the system's /bin/sh from a directory", root, "bin/sh", AT_REALDEV);

	char fifo[300], lib[300], p2[400];
	snprintf(fifo, sizeof fifo, "%s/fifo", dir); mkfifo(fifo, 0644);
	snprintf(lib, sizeof lib, "%s/lib", dir); symlink("/usr/lib", lib);
	int ff = open(fifo, O_RDONLY | O_NONBLOCK);
	t("fdonly, a named pipe", ff, NULL, AT_FDONLY);
	t("fdonly|realdev, a named pipe", ff, NULL, AT_FDONLY | AT_REALDEV);
	t("real device: a named pipe's path", AT_FDCWD, fifo, AT_REALDEV);
	t("real device, not following: /etc/", AT_FDCWD, "/etc/", AT_REALDEV | AT_SYMLINK_NOFOLLOW);
	t("real device, not following: /etc/.", AT_FDCWD, "/etc/.", AT_REALDEV | AT_SYMLINK_NOFOLLOW);
	t("real device, not following: a link to /usr/lib", AT_FDCWD, lib, AT_REALDEV | AT_SYMLINK_NOFOLLOW);
	snprintf(p2, sizeof p2, "%s/..", lib); t("real device, not following: a link to /usr/lib, then ..", AT_FDCWD, p2, AT_REALDEV | AT_SYMLINK_NOFOLLOW);
	snprintf(p2, sizeof p2, "%s/.", lib); t("real device, not following: a link to /usr/lib, then .", AT_FDCWD, p2, AT_REALDEV | AT_SYMLINK_NOFOLLOW);
	snprintf(p2, sizeof p2, "%s/", lib); t("real device, not following: a link to /usr/lib, then /", AT_FDCWD, p2, AT_REALDEV | AT_SYMLINK_NOFOLLOW);
	snprintf(p2, sizeof p2, "/dev/fd/%d", home); t("/dev/fd/N of /Users", AT_FDCWD, p2, 0);
	t("real device: /dev/fd/N of /Users", AT_FDCWD, p2, AT_REALDEV);
	snprintf(p2, sizeof p2, "/dev/fd/%d", dyld); t("real device: /dev/fd/N of dyld", AT_FDCWD, p2, AT_REALDEV);
	t("real device, not following: /dev/fd/N of dyld", AT_FDCWD, p2, AT_REALDEV | AT_SYMLINK_NOFOLLOW);
	snprintf(p2, sizeof p2, "/dev/fd/%d", p[0]); t("/dev/fd/N of a pipe", AT_FDCWD, p2, 0);
	old("none, /usr/lib/dyld", AT_FDCWD, "/usr/lib/dyld", 0);
	old("realdev, /usr/lib/dyld", AT_FDCWD, "/usr/lib/dyld", AT_REALDEV);
	old("fdonly, /", root, NULL, AT_FDONLY);
	old("fdonly|realdev, /", root, NULL, AT_FDONLY | AT_REALDEV);
	old("fdonly, a named pipe", ff, NULL, AT_FDONLY);
	old("fdonly, a pipe", p[0], NULL, AT_FDONLY);
	old("an unknown flag", AT_FDCWD, "/", 0x1000);
	old("no links: a link last", AT_FDCWD, lib, AT_SYMLINK_NOFOLLOW_ANY);
	snprintf(p2, sizeof p2, "%s/dyld", lib); old("no links: through a link", AT_FDCWD, p2, AT_SYMLINK_NOFOLLOW_ANY);
	old("beneath: from the root", root, "/usr", AT_RESOLVE_BENEATH);
	close(ff); unlink(fifo); unlink(lib);
	unlink(link); unlink(file); rmdir(sub); rmdir(dir);
	return 0;
}
