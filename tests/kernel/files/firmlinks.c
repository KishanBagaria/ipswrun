// A direct name under Data and the ordinary firmlink name reach one
// vnode. The directories above a target are separate from the system's.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#define DATA "/System/Volumes/Data"

static int same(const char *a, const char *b) {
	struct stat x, y;
	return !stat(a, &x) && !stat(b, &y) && x.st_dev == y.st_dev && x.st_ino == y.st_ino;
}

static int paths(const char *name, const char *full, const char *relative, const char *physical) {
	struct attrlist a = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_FULLPATH,
	    .forkattr = ATTR_CMNEXT_RELPATH | ATTR_CMNEXT_NOFIRMLINKPATH};
	struct {
		uint32_t length;
		attrreference_t refs[3];
		char strings[4096];
	} buf;
	if (getattrlist(name, &a, &buf, sizeof buf, FSOPT_ATTR_CMN_EXTENDED)) return 0;
	const char *want[] = {full, relative, physical};
	for (int i = 0; i < 3; i++) {
		const char *got = (const char *)&buf.refs[i] + buf.refs[i].attr_dataoffset;
		if (strcmp(got, want[i])) return 0;
	}
	return 1;
}

static int check(const char *suffix, const char *expected) {
	char name[1024], path[1024];
	struct statfs fs;
	snprintf(name, sizeof name, DATA "%s", suffix);
	int fd = open(name, O_RDONLY);
	if (fd < 0) return 0;
	int ok = !fcntl(fd, F_GETPATH, path) && !strcmp(path, expected) &&
	         same(name, expected) && !statfs(name, &fs) &&
	         !strcmp(fs.f_mntonname, !strcmp(expected, "/") || !strcmp(expected, "/usr") ? "/" : DATA);
	close(fd);
	return ok;
}

int main(void) {
	int merged = check("/private/var", "/private/var") && check("/Applications", "/Applications") &&
	             check("/usr/local", "/usr/local") && check("/System/Library/Caches", "/System/Library/Caches");
	int attrs = paths(DATA "/private/tmp", "/private/tmp", "/private/tmp", DATA "/private/tmp") &&
	            paths("/usr/local", "/usr/local", "/usr/local", DATA "/usr/local") &&
	            paths(DATA "/usr", DATA "/usr", "/usr", DATA "/usr") &&
	            paths(DATA, DATA, "/", DATA) && paths("/dev/null", "/dev/null", "/null", "/dev/null");
	int parent = check("/private/..", "/") && check("/usr/local/..", "/usr");
	int separate = check("/usr", DATA "/usr") && !same(DATA "/usr", "/usr") &&
	               access(DATA "/usr/lib/dyld", F_OK) < 0 && errno == ENOENT;
	DIR *dir = opendir(DATA);
	if (!dir) return 1;
	int listed = 0;
	struct dirent *entry;
	while ((entry = readdir(dir))) {
		if (!strcmp(entry->d_name, "private")) listed |= 1;
		if (!strcmp(entry->d_name, "usr")) listed |= 2;
		if (!strcmp(entry->d_name, "Applications")) listed |= 4;
	}
	closedir(dir);
	char tmp[] = "/private/tmp/firmlink.XXXXXX", other[1024], path[1024];
	int fd = mkstemp(tmp);
	if (fd < 0) return 1;
	snprintf(other, sizeof other, DATA "%s", tmp);
	int alias = open(other, O_RDONLY);
	int shared = alias >= 0 && same(tmp, other) && !fcntl(alias, F_GETPATH, path) &&
	             !strcmp(path, tmp) && !unlink(other) && access(tmp, F_OK) < 0 && errno == ENOENT;
	if (alias >= 0) close(alias);
	close(fd);
	if (!shared) unlink(tmp);
	printf("merged %d parent %d separate %d listed %d shared %d attrs %d\n", merged, parent, separate, listed == 7, shared, attrs);
	return !(merged && parent && separate && listed == 7 && shared && attrs);
}
