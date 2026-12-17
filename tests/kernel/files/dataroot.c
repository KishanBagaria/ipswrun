// The data volume's root where it is mounted (/System/Volumes/Data), and Preboot's: what stat,
// getattrlist, statfs and a listing of the directory they are in say of them, and what renaming
// and linking from the data volume to the system volume say. It prints the same on a Mac as
// under ipswrun.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

char *sandbox_extension_issue_file(const char *class, const char *path, unsigned flags);

static uint64_t listed(const char *dir, const char *name) {
	DIR *d = opendir(dir);
	struct dirent *e;
	uint64_t ino = 0;
	while (d && (e = readdir(d)))
		if (!strcmp(e->d_name, name))
			ino = e->d_ino;
	if (d)
		closedir(d);
	return ino;
}

struct ids {
	uint32_t len;
	fsobj_id_t objid;
	uint64_t fileid;
	uint32_t mountstatus;
} __attribute__((packed));

static void volume(const char *path, const char *name) {
	struct stat st, root, up, parent;
	struct statfs sf, rootfs;
	if (stat(path, &st) || stat("/", &root) || statfs(path, &sf) || statfs("/", &rootfs)) {
		printf("%s: %s\n", path, strerror(errno));
		return;
	}
	char dots[PATH_MAX];
	snprintf(dots, sizeof dots, "%s/..", path);
	stat(dots, &up);
	stat("/System/Volumes", &parent);
	printf("%s: device %s, %s; flags %#x, mode %o\n", path, st.st_dev == root.st_dev ? "the root's" : "its own",
	       st.st_ino == 2 ? "number 2" : st.st_ino == 0x0fffffff00000002ULL ? "number 2, marked" : "another number", st.st_flags, st.st_mode);
	printf("  statfs: %s id, mounted on %s\n", sf.f_fsid.val[0] == rootfs.f_fsid.val[0] ? "the root's" : "its own", sf.f_mntonname);
	struct attrlist al = {ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_OBJID | ATTR_CMN_FILEID, 0, ATTR_DIR_MOUNTSTATUS, 0, 0};
	struct ids r;
	if (getattrlist(path, &al, &r, sizeof r, 0) == 0)
		printf("  getattrlist: object %u, file id %s, mount status %#x\n", r.objid.fid_objno, r.fileid == st.st_ino ? "stat's" : "another", r.mountstatus);
	uint64_t entry = listed("/System/Volumes", name);
	printf("  listed in /System/Volumes: %s\n", entry == st.st_ino ? "as stat says" : entry ? "another number" : "not there");
	printf("  ..: %s\n", up.st_ino == parent.st_ino && up.st_dev == parent.st_dev ? "/System/Volumes" : "another");
}

static void token(const char *path) {
	char *token = sandbox_extension_issue_file("com.apple.app-sandbox.read", path, 0);
	if (token) {
		// after the signature: 00, flags, pid, version, length, class, there, device, number, class number, path
		char *field[16] = {0};
		int n = 0;
		for (char *at = strchr(token, ';'); at && n < 16; at = strchr(at + 1, ';'))
			field[n++] = at + 1;
		if (n >= 11) {
			*strchr(field[6], ';') = 0;
			*strchr(field[8], ';') = 0;
			*strchr(field[9], ';') = 0;
			printf("token of %s: there %s, number %s, class %s, path %s\n", path, field[6], field[8], field[9], field[10]);
		}
	} else
		printf("token of %s: %s\n", path, strerror(errno));
}

ssize_t fsgetpath(char *buf, size_t size, fsid_t *fsid, uint64_t obj);

int main(void) {
	volume("/System/Volumes/Data", "Data");
	volume("/System/Volumes/Preboot", "Preboot");
	// The root found by its number, once the directory it is mounted in has been listed.
	struct stat st;
	struct statfs sf;
	char found[PATH_MAX];
	if (stat("/System/Volumes/Data", &st) == 0 && statfs("/System/Volumes/Data", &sf) == 0) {
		listed("/System/Volumes", "Data");
		ssize_t n = fsgetpath(found, sizeof found, &sf.f_fsid, st.st_ino);
		printf("the root by its number: %s\n", n < 0 ? strerror(errno) : found);
	}
	token("/System/Volumes/Data");
	token("/System/Volumes/Data/");
	token("/System/Volumes/Data/dataroot-not-there");
	char own[PATH_MAX];
	snprintf(own, sizeof own, "%s/dataroot-%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	close(open(own, O_CREAT | O_WRONLY, 0644));
	int renamed = rename(own, "/usr/dataroot-probe");
	printf("rename into /usr: %s\n", renamed ? strerror(errno) : "done");
	int linked = link(own, "/usr/dataroot-probe");
	printf("link into /usr: %s\n", linked ? strerror(errno) : "done");
	unlink(own);
	return 0;
}
