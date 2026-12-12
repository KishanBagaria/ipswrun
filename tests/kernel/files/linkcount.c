// Compare ATTR_FILE_LINKCOUNT with stat by name and by open descriptor.
// The image names share a vnode on newer releases. Writable aliases change while the file stays open.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <unistd.h>

static void counts(const char *name, const char *path, int fd) {
	struct attrlist a = {.bitmapcount = ATTR_BIT_MAP_COUNT, .fileattr = ATTR_FILE_LINKCOUNT};
	struct { uint32_t size, links; } byname, opened;
	struct stat st, fst;
	if (fd < 0 || fstat(fd, &fst) || fgetattrlist(fd, &a, &opened, sizeof opened, 0) || opened.size != sizeof opened) exit(1);
	if (path) {
		if (stat(path, &st) || getattrlist(path, &a, &byname, sizeof byname, 0) || byname.size != sizeof byname) exit(2);
		printf("%s: stat %d, getattrlist %u, ", name, st.st_nlink, byname.links);
	} else {
		printf("%s: ", name);
	}
	printf("fstat %d, fgetattrlist %u\n", fst.st_nlink, opened.links);
}

static void image(const char *name, const char *path) {
	int fd = open(path, O_RDONLY);
	counts(name, path, fd);
	close(fd);
}

int main(void) {
	image("GMT", "/usr/share/zoneinfo.default/GMT");
	image("Greenwich", "/usr/share/zoneinfo.default/Greenwich");
	image("system version", "/System/Library/CoreServices/SystemVersion.plist");

	char dir[1024];
	snprintf(dir, sizeof dir, "%s/linkcount.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	if (!mkdtemp(dir) || chdir(dir)) return 3;
	int fd = open("file", O_RDWR | O_CREAT | O_EXCL, 0600);
	counts("created", "file", fd);
	if (link("file", "alias")) return 4;
	counts("linked", "alias", fd);
	if (unlink("file")) return 5;
	counts("survivor", "alias", fd);
	if (unlink("alias")) return 6;
	counts("unlinked", NULL, fd);
	close(fd);
	return chdir("/") || rmdir(dir);
}
