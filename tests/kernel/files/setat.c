// setattrlistat and setattrlist share XNU's path lookup rules. Check the
// changed inode by timestamp and with separate watches on link and file.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/attr.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <unistd.h>

enum { plain = -3, any = 0x800, beneath = 0x1000 };
static struct attrlist dates = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_MODTIME};
static int dir, file, linkfd, q;

static int result(int r) { return r < 0 ? -errno : r; }

static void watch(int fd) {
	struct kevent e;
	EV_SET(&e, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_ATTRIB, 0, NULL);
	if (kevent(q, &e, 1, NULL, 0, NULL)) exit(1);
}

static void events(const char *label, int rc) {
	struct kevent out[2];
	int n = kevent(q, NULL, 0, out, 2, &(struct timespec){0});
	if (n < 0) exit(2);
	int mask = 0;
	for (int i = 0; i < n; i++) {
		if (out[i].fflags != NOTE_ATTRIB) exit(3);
		mask |= out[i].ident == file ? 1 : out[i].ident == linkfd ? 2 : 4;
	}
	printf("%s result %d events %d\n", label, rc, mask);
}

static long modified(int fd) {
	struct stat st;
	if (fstat(fd, &st)) exit(4);
	return st.st_mtimespec.tv_sec;
}

static void date(const char *name, int fd, const char *path, int flags, long sec) {
	struct timespec value = {sec, 0};
	int rc = fd == plain ? setattrlist(path, &dates, &value, sizeof value, flags) :
	                    setattrlistat(fd, path, &dates, &value, sizeof value, flags);
	rc = result(rc);
	printf("%x file %ld link %ld ", flags, modified(file), modified(linkfd));
	events(name, rc);
}

// An invalid bitmap is rejected before the value buffer is copied.
// Use an inaccessible buffer so no attribute can be changed here.
static void masks(void) {
	struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT};
	attrgroup_t *fields[] = {&list.commonattr, &list.volattr, &list.dirattr, &list.fileattr, &list.forkattr, &list.commonattr};
	const char *names[] = {"common", "volume", "directory", "file", "fork", "volume-common"};
	unsigned accepted[] = {ATTR_CMN_SETMASK, ATTR_VOL_SETMASK, ATTR_DIR_SETMASK, ATTR_FILE_SETMASK, ATTR_FORK_SETMASK, ATTR_CMN_VOLSETMASK};
	for (int i = 0; i < 6; i++) {
		if (i == 5) list.volattr = ATTR_VOL_INFO;
		unsigned rejected = 0;
		for (unsigned bit = 1; bit; bit <<= 1) {
			if (bit & accepted[i]) continue;
			*fields[i] = bit;
			int error = result(setattrlistat(dir, "file", &list, NULL, 16, 0));
			if (error == -EINVAL) rejected |= bit;
			else printf("%s %x error %d\n", names[i], bit, error);
		}
		*fields[i] = 0;
		printf("%s invalid %08x\n", names[i], rejected);
	}
	printf("volume marker %d\n", result(setattrlistat(dir, "file", &list, NULL, 16, 0)));
	list.fileattr = ATTR_FILE_DEVTYPE;
	printf("volume with file %d\n", result(setattrlistat(dir, "file", &list, NULL, 16, 0)));
	list.fileattr = 0;
	list.forkattr = 1;
	printf("volume with fork %d\n", result(setattrlistat(dir, "file", &list, NULL, 16, 0)));
	list.forkattr = 0;
	list.dirattr = 1;
	printf("volume with directory %d\n", result(setattrlistat(dir, "file", &list, NULL, 16, 0)));
	list.dirattr = 0;
	list.volattr = 0;
	list.fileattr = ATTR_FILE_DEVTYPE;
	printf("settable file %d\n", result(setattrlistat(dir, "file", &list, NULL, 16, 0)));
}

int main(void) {
	char tmp[1024], absolute[1024];
	snprintf(tmp, sizeof tmp, "%s/setat.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	if (!mkdtemp(tmp)) return 5;
	snprintf(absolute, sizeof absolute, "%s/file", tmp);
	dir = open(tmp, O_DIRECTORY | O_RDONLY);
	if (dir < 0 || fchdir(dir) || mkdir("sub", 0700) || symlink("file", "link") ||
	    symlink("sub", "alias") || symlink("../file", "sub/back") ||
	    symlink(absolute, "abs") || symlink("loop", "loop")) return 6;
	file = open("file", O_RDWR | O_CREAT | O_EXCL, 0600);
	linkfd = open("link", O_RDONLY | O_SYMLINK);
	q = kqueue();
	struct timespec initial = {1000, 0};
	if (file < 0 || linkfd < 0 || q < 0 ||
	    setattrlist("file", &dates, &initial, sizeof initial, 0) ||
	    setattrlist("link", &dates, &initial, sizeof initial, FSOPT_NOFOLLOW)) return 7;
	watch(file);
	watch(linkfd);
	date("link", dir, "link", any, 1100);
	date("follow", dir, "link", beneath, 1200);
	date("both", dir, "link", any | beneath, 1300);
	date("plain link", plain, "link", any, 1400);
	date("plain follow", plain, "link", beneath, 1500);
	date("plain absolute", plain, absolute, beneath, 1600);
	date("intermediate", dir, "alias/back", any, 1700);
	date("intermediate", dir, "alias/back", beneath, 1800);
	date("inside", dir, "sub/../file", beneath, 1900);
	date("absolute name", -1, absolute, beneath, 2000);
	date("absolute link", dir, "abs", beneath, 2100);
	date("no follow", dir, "abs", FSOPT_NOFOLLOW | beneath, 2200);
	date("cycle", dir, "loop", beneath, 2300);
	date("missing", dir, "missing/../../file", beneath, 2400);
	date("escape", dir, "sub/../../file", beneath, 2500);
	date("not dir", file, "file", any, 2600);
	date("bad fd", -1, "", any, 2700);
	date("slash", dir, "link/", any, 2800);
	date("at flag", dir, "link", 0x2000, 2900);
	date("unknown", dir, "link", 0x80000000, 3000);
	date("combined", dir, "link", 0xffffffff, 3100);
	events("fchmodat", result(fchmodat(dir, "link", 0640, 0x800)));
	events("fchownat", result(fchownat(dir, "link", getuid(), -1, 0x800)));
	if (__builtin_available(macOS 27.0, iOS 27.0, *))
		events("fchflagsat", result(fchflagsat(dir, "link", UF_NODUMP, 0x800)));
	struct attrlist bad = {};
	const char *paths[] = {"none", "file", "alias/back", "abs"};
	for (int i = 0; i < 4; i++) {
		int flags = i == 2 ? any : beneath;
		int rc = result(setattrlistat(dir, paths[i], &bad, &initial, sizeof initial, flags));
		int fault = result(setattrlistat(dir, paths[i], NULL, &initial, sizeof initial, flags));
		printf("bad list %s result %d null %d\n", paths[i], rc, fault);
	}
	close(q);
	masks();
	close(file);
	close(linkfd);
	unlink("loop");
	unlink("abs");
	unlink("alias");
	unlink("link");
	unlink("sub/back");
	unlink("file");
	rmdir("sub");
	close(dir);
	return chdir("/") || rmdir(tmp);
}
