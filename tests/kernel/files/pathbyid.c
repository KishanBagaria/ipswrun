// fsgetpath_ext is declared in XNU's fsgetpath_private.h. Compare
// ordinary lookups with the unmerged data volume paths on macOS.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsgetpath.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

extern ssize_t fsgetpath_ext(char *, size_t, fsid_t *, uint64_t, uint32_t);
enum { physical = 0x80, realfsid = 0x200 };
static const char data[] = "/System/Volumes/Data";
static char out[8193];

static int result(ssize_t n) { return n < 0 ? -errno : (int)n; }

static void paths(const char *label, fsid_t fs, uint64_t ino, const char *expected) {
	unsigned flags[] = {0, physical, realfsid, physical | realfsid};
	printf("%s", label);
	for (int i = 0; i < 4; i++) {
		int n = result(fsgetpath_ext(out, 8192, &fs, ino, flags[i]));
		if (n < 0) printf(" %d", n);
		else if (n != strlen(out)+1) printf(" wrong-length");
		else if (!strcmp(out, expected)) printf(" same");
		else if (!strcmp(out, data)) printf(" data-root");
		else if (!strncmp(out, data, sizeof data-1) && !strcmp(out+sizeof data-1, expected)) printf(" data");
		else printf(" other");
	}
	puts("");
}

static void failure(const char *label, char *buf, size_t size, fsid_t *fs, uint64_t ino) {
	int basic = result(fsgetpath(buf, size, fs, ino));
	int ext = result(fsgetpath_ext(buf, size, fs, ino, 0));
	printf("%s basic %d extended %d\n", label, basic, ext);
}

int main(void) {
	char tmp[1024], path[1024], name[1024];
	snprintf(tmp, sizeof tmp, "%s/pathbyid.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	if (!mkdtemp(tmp)) return 1;
	snprintf(name, sizeof name, "%s/file", tmp);
	int fd = open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
	struct stat st, system;
	struct statfs filefs, rootfs, devfs;
	if (fd < 0 || fcntl(fd, F_GETPATH, path) || fstat(fd, &st) ||
	    stat("/usr/lib/dyld", &system) || statfs("/", &rootfs) ||
	    statfs("/dev", &devfs) || statfs(name, &filefs)) return 2;
	fsid_t file = filefs.f_fsid, root = rootfs.f_fsid;
	paths("file", file, st.st_ino, path);
	paths("file by system", root, st.st_ino, path);
	paths("system", root, system.st_ino, "/usr/lib/dyld");
	paths("system by file volume", file, system.st_ino, "/usr/lib/dyld");
	paths("root", root, 2, "/");
	paths("file volume root", file, 2, "/");
	paths("root object three", root, 3, "/");
	paths("file object three", file, 3, "/");
	file.val[1] = -1;
	paths("ignored second word", file, st.st_ino, path);
	fsid_t invalid = {{-1, 0}};
	failure("bad volume", out, 128, &invalid, 2);
	failure("device", out, 128, &devfs.f_fsid, 2);
	failure("missing object", out, 128, &file, UINT64_MAX);
	failure("object zero", out, 128, &file, 0);
	failure("object one", out, 128, &file, 1);
	failure("zero size", out, 0, &root, 2);
	failure("short", out, 1, &root, 2);
	failure("exact", out, 2, &root, 2);
	failure("large", out, 8192, &root, 2);
	failure("oversize", out, 8193, &root, 2);
	failure("bad volume zero id", out, 128, &invalid, 0);
	failure("missing short", out, 1, &file, UINT64_MAX);
	failure("bad pointer", NULL, 128, &root, 2);
	failure("bad pointer short", NULL, 1, &root, 2);
	failure("null volume zero size", out, 0, NULL, 2);
	printf("bad flags %d null volume %d\n", result(fsgetpath_ext(out, 128, &root, 2, 1)),
	       result(fsgetpath_ext(out, 128, NULL, 2, 1)));
	size_t size = strlen(path);
	memset(out, 'x', sizeof out);
	int small = result(fsgetpath(out, size, &file, st.st_ino));
	printf("short file %d untouched %d", small, out[0] == 'x');
	int fit = result(fsgetpath_ext(out, size+1, &file, st.st_ino, 0));
	printf(" fit %d\n", fit == size+1 && !strcmp(path, out) && out[size+1] == 'x');
	if (chmod(tmp, 0600)) return 3;
	failure("locked too small", out, 5, &file, st.st_ino);
	failure("locked fits leaf", out, 6, &file, st.st_ino);
	paths("unsearchable", file, st.st_ino, path);
	if (chmod(tmp, 0700)) return 4;
	close(fd);
	if (unlink(name)) return 5;
	paths("gone", file, st.st_ino, path);
	return rmdir(tmp) != 0;
}
