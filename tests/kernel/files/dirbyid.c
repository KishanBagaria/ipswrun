// Ask by a directory record's file number without first calling stat on
// the child. Check the surviving names of a data file by the same ID.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsgetpath.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static uint64_t listed(const char *dir, const char *name) {
	DIR *d = opendir(dir);
	if (!d) exit(1);
	uint64_t id = 0;
	struct dirent *e;
	while ((e = readdir(d))) {
		if (!strcmp(name, e->d_name)) {
			id = e->d_ino;
			break;
		}
	}
	closedir(d);
	if (!id) exit(2);
	return id;
}

static void lookup(const char *label, fsid_t fs, uint64_t id) {
	char out[1024];
	if (fsgetpath(out, sizeof out, &fs, id) < 0) printf("%s: errno %d\n", label, errno);
	else printf("%s: %s\n", label, strrchr(out, '/') + 1);
}

int main(void) {
	struct statfs vol;
	const char *system = "/System/Library/CoreServices";
	if (statfs(system, &vol)) return 3;
	lookup("image", vol.f_fsid, listed(system, "SystemVersion.plist"));
	lookup("symlink", vol.f_fsid, listed(system, ".SystemVersionPlatform.plist"));
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/dirbyid.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	if (!mkdtemp(dir) || chdir(dir) || statfs(".", &vol)) return 4;
	int fd = open("original", O_CREAT | O_RDWR, 0600);
	if (fd < 0) return 5;
	uint64_t id = listed(".", "original");
	lookup("data", vol.f_fsid, id);
	struct stat st;
	if (fstat(fd, &st) || st.st_ino != id || link("original", "alias")) return 6;
	lookup("linked", vol.f_fsid, id);
	if (stat("alias", &st)) return 12;
	lookup("stat alias", vol.f_fsid, id);
	if (stat("original", &st)) return 13;
	lookup("stat original", vol.f_fsid, id);
	listed(".", "alias");
	lookup("list", vol.f_fsid, id);
	if (unlink("original")) return 7;
	lookup("survivor", vol.f_fsid, id);
	if (fstat(fd, &st)) return 8;
	lookup("descriptor", vol.f_fsid, id);
	if (rename("alias", "moved")) return 9;
	lookup("renamed", vol.f_fsid, id);
	if (unlink("moved") || fstat(fd, &st)) return 10;
	lookup("removed", vol.f_fsid, id);
	close(fd);
	if (chdir("/") || rmdir(dir)) return 11;
	return 0;
}
