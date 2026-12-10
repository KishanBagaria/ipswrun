// A file's number and its directory's, and finding either again by it (fsgetpath): the parent a
// file names is the number its directory says of itself, a volume's root names itself, a file
// renamed is found under its new name, and one removed is not found. It prints the same
// natively on a Mac as under ipswrun.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/fsgetpath.h>
int main(void) {
	char dir[512], file[600], tmp[600];
	snprintf(dir, sizeof dir, "%s/byid.%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	mkdir(dir, 0700);
	snprintf(file, sizeof file, "%s/store", dir);
	snprintf(tmp, sizeof tmp, "%s/store~", dir);
	close(open(file, O_CREAT | O_WRONLY, 0600));
	struct attrlist al = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_FSID | ATTR_CMN_OBJID | ATTR_CMN_OBJPERMANENTID | ATTR_CMN_PAROBJID | ATTR_CMN_FILEID | ATTR_CMN_PARENTID};
	struct { uint32_t len; fsid_t fsid; fsobj_id_t obj, perm, par; uint64_t fileid, parentid; } __attribute__((packed)) a = {0};
	struct stat s, ds; struct statfs f;
	stat(file, &s); stat(dir, &ds); statfs(file, &f);
	int r = getattrlist(file, &al, &a, sizeof a, 0);
	printf("getattrlist %d: fsid is statfs's %d; object id is the inode %d, permanent %d, file id %d; parent is the directory's inode: %d, %d\n", r, a.fsid.val[0] == f.f_fsid.val[0] && a.fsid.val[1] == f.f_fsid.val[1],
	       a.obj.fid_objno == (uint32_t)s.st_ino, a.perm.fid_objno == (uint32_t)s.st_ino, a.fileid == s.st_ino, a.par.fid_objno == (uint32_t)ds.st_ino, a.parentid == ds.st_ino);
	char got[1024];
	ssize_t n = fsgetpath(got, sizeof got, &f.f_fsid, a.fileid);
	printf("the file by its id: %s\n", n > 0 ? (strstr(got, "/store") ? "found" : got) : strerror(errno));
	n = fsgetpath(got, sizeof got, &f.f_fsid, a.parentid);
	printf("its directory by the parent id: %s\n", n > 0 ? (strstr(got, "byid.") ? "found" : got) : strerror(errno));
	close(open(tmp, O_CREAT | O_WRONLY, 0600));
	stat(tmp, &s);
	rename(tmp, file);
	n = fsgetpath(got, sizeof got, &f.f_fsid, s.st_ino);
	printf("a file renamed over another, by its id: %s\n", n > 0 ? (strstr(got, "/store") && !strstr(got, "~") ? "found under its new name" : got) : strerror(errno));
	struct { uint32_t len; fsid_t fsid; fsobj_id_t obj, perm, par; uint64_t fileid, parentid; } __attribute__((packed)) root = {0}, usr = {0};
	getattrlist("/", &al, &root, sizeof root, 0);
	getattrlist("/usr", &al, &usr, sizeof usr, 0);
	printf("the root's parent is itself: %d; a directory in it names the root: %d\n", root.parentid == root.fileid, usr.parentid == root.fileid);
	unlink(file);
	n = fsgetpath(got, sizeof got, &f.f_fsid, s.st_ino);
	printf("once removed: %s\n", n > 0 ? got : strerror(errno));
	rmdir(dir);
	return 0;
}
