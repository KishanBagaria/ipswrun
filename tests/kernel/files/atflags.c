// Flag validation precedes nameiat, even for a /dev/fd path. Track which
// of a link and its target actually received the requested changes.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

enum { last = 0x20, any = 0x800, beneath = 0x2000 };

static int result(int n) { return n < 0 ? -errno : n; }

static void check(const char *label, int dir, const char *path, int flags) {
	int mode = result(fchmodat(dir, path, 0640, flags));
	int owner = result(fchownat(dir, path, -1, -1, flags));
	int bits = -1;
	if (__builtin_available(macOS 27.0, iOS 27.0, *))
		bits = result(fchflagsat(dir, path, UF_NODUMP, flags));
	printf("%s %x mode %d owner %d flags %d\n", label, flags, mode, owner, bits);
}

static void show(int dir, const char *path) {
	struct stat st;
	if (fstatat(dir, path, &st, AT_SYMLINK_NOFOLLOW)) exit(2);
	printf("%s mode %o nodump %d\n", path, st.st_mode & 0777, !!(st.st_flags & UF_NODUMP));
}

int main(void) {
	char tmp[1024];
	snprintf(tmp, sizeof tmp, "%s/atflags.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	if (!mkdtemp(tmp)) return 1;
	int dir = open(tmp, O_RDONLY | O_DIRECTORY);
	int file = openat(dir, "file", O_RDWR | O_CREAT | O_EXCL, 0600);
	int dev = open("/dev/fd", O_RDONLY | O_DIRECTORY);
	char absolute[1024], fdpath[64], number[32];
	snprintf(absolute, sizeof absolute, "%s/file", tmp);
	snprintf(fdpath, sizeof fdpath, "/dev/fd/%d", file);
	snprintf(number, sizeof number, "%d", file);
	if (file < 0 || dev < 0 || mkdirat(dir, "sub", 0700) ||
	    symlinkat("file", dir, "link") || symlinkat("sub", dir, "alias") ||
	    symlinkat(absolute, dir, "abs") || symlinkat("../file", dir, "sub/back")) return 3;

	check("final link", dir, "link", any);
	show(dir, "link");
	show(dir, "file");
	check("intermediate", dir, "alias/back", any);
	check("intermediate", dir, "alias/back", any | beneath);
	check("intermediate", dir, "alias/back", beneath);
	check("directory link slash", dir, "alias/", any);
	check("directory link dot", dir, "alias/.", any);
	check("link slash", dir, "link/", any);
	check("link slash", dir, "link/", last);
	check("missing before escape", dir, "missing/../../no-such-atflags", beneath);
	check("file before escape", dir, "file/../../no-such-atflags", beneath);
	if (mkdirat(dir, "locked", 0600) || symlinkat("loop", dir, "loop")) return 4;
	check("locked before parent", dir, "locked/../file", beneath);
	check("locked before parent", dir, "locked/../file", any);
	check("loop", dir, "loop", beneath);
	check("inside", dir, "sub/../file", beneath);
	check("outside", dir, "../no-such-atflags", beneath);
	check("absolute", dir, absolute, beneath);
	check("absolute symlink", dir, "abs", beneath);
	check("absolute as prefix", dir, "abs/file", beneath | any);
	check("absolute as prefix", dir, "abs/file", beneath);
	check("absolute symlink", dir, "abs", beneath | last);
	check("absolute symlink", dir, "abs", beneath | any);
	check("file", dir, "file", any | beneath | last);
	check("relative fd", dev, number, any | beneath);
	check("absolute fd", -1, fdpath, any);
	check("absolute fd", -1, fdpath, beneath);
	check("bad fd", dev, "99999", any);
	check("bad fd", dev, "99999", 1);
	check("bad directory", -1, "file", beneath);
	check("not a directory", file, "file", any);
	check("empty", dir, "", beneath);
	check("empty bad directory", -1, "", any);
	check("missing", dir, "missing", any | beneath);
	for (int bit = 1; bit <= 0x4000; bit *= 2) check("bit", dir, "file", bit);
	check("invalid combined", -1, "file", 1 | any | beneath);
	check("invalid path", -1, NULL, 1);
	close(file);
	close(dev);
	unlinkat(dir, "locked", AT_REMOVEDIR);
	unlinkat(dir, "loop", 0);
	unlinkat(dir, "alias", 0);
	unlinkat(dir, "abs", 0);
	unlinkat(dir, "link", 0);
	unlinkat(dir, "sub/back", 0);
	unlinkat(dir, "sub", AT_REMOVEDIR);
	unlinkat(dir, "file", 0);
	close(dir);
	return rmdir(tmp) != 0;
}
