// The numbers and devices a Mac gives of its two volumes when it is asked for the real device's:
// fstatat with AT_REALDEV and the getattrlist calls with FSOPT_RETURN_REALDEV. A file of the
// system's volume is then on that volume's own device; the data volume's root has the number 2,
// which is otherwise marked as the system's are; and the parent of a folder a firmlink leads to is
// the folder it is in on the data volume, not the one the firmlink is in. mds makes the numbers of a
// path's folders so, and its store finds what is below a folder by them. A listing by
// getattrlistbulk gives a mounted volume or a firmlink as the system volume's own folder beneath it;
// where the kind is not asked for, the firmlink is followed.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>
#ifndef AT_REALDEV
#define AT_REALDEV 0x200
#endif
#ifndef AT_FDONLY
#define AT_FDONLY 0x400
#endif
#ifndef FSOPT_RETURN_REALDEV
#define FSOPT_RETURN_REALDEV 0x200
#endif
#define DATA "/System/Volumes/Data"
#define REAL FSOPT_RETURN_REALDEV

static uint32_t sysfs, datafs, prefs;
static uint64_t number(const char *path) {
	struct stat st;
	return stat(path, &st) ? 0 : st.st_ino;
}
static const char *dev(uint32_t d) {
	return d == sysfs ? "system" : d == datafs ? "data" : d == prefs ? "preboot" : "other";
}
// What a number is the number of; an object id has its low half.
static const char *names[] = {"/usr", DATA "/usr", "/System", DATA "/System", "/System/Volumes", "/Users", "/usr/local", "/usr/lib", 0};
static const char *of(uint64_t n, uint64_t mask) {
	if (n == 2) return "2";
	if (n == 0x0fffffff00000002) return "marked 2";
	for (int i = 0; names[i]; i++) if (n == (number(names[i]) & mask)) return names[i];
	return n ? "another" : "0";
}

struct ids {
	uint32_t length;
	attribute_set_t returned;
	dev_t dev;
	fsid_t fsid;
	fsobj_id_t obj, perm, par;
	uint64_t file, parent;
	dev_t realdev;
	fsid_t realfsid;
} __attribute__((packed));

static struct attrlist wanted(void) {
	return (struct attrlist){.bitmapcount = ATTR_BIT_MAP_COUNT,
	    .commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_DEVID | ATTR_CMN_FSID | ATTR_CMN_OBJID | ATTR_CMN_OBJPERMANENTID | ATTR_CMN_PAROBJID | ATTR_CMN_FILEID | ATTR_CMN_PARENTID,
	    .forkattr = ATTR_CMNEXT_REALDEVID | ATTR_CMNEXT_REALFSID};
}

static void show(const char *how, int r, const struct ids *a) {
	if (r) {
		printf("  %s: errno %d\n", how, errno);
		return;
	}
	printf("  %s: dev %s fsid %s", how, dev(a->dev), dev(a->fsid.val[0]));
	printf(", file %s", of(a->file, ~0ull));
	printf(" parent %s", of(a->parent, ~0ull));
	printf(", object %s", of(a->obj.fid_objno, 0xffffffff));
	printf(" permanent %s", of(a->perm.fid_objno, 0xffffffff));
	printf(" parent %s", of(a->par.fid_objno, 0xffffffff));
	printf(", really %s %s\n", dev(a->realdev), dev(a->realfsid.val[0]));
}

static void one(const char *path) {
	struct stat st, real, fdreal;
	printf("%s\n", path);
	int fd = open(path, O_RDONLY);
	if (fstatat(AT_FDCWD, path, &st, 0) || fstatat(AT_FDCWD, path, &real, AT_REALDEV) || fstatat(fd, "", &fdreal, AT_FDONLY | AT_REALDEV)) {
		printf("  stat: errno %d\n", errno);
	} else {
		printf("  stat: dev %s number %s;", dev(st.st_dev), of(st.st_ino, ~0ull));
		printf(" real dev %s number %s;", dev(real.st_dev), of(real.st_ino, ~0ull));
		printf(" of the descriptor %s %s\n", dev(fdreal.st_dev), of(fdreal.st_ino, ~0ull));
	}
	struct attrlist al = wanted();
	struct ids a;
	show("getattrlist", getattrlist(path, &al, &a, sizeof a, FSOPT_ATTR_CMN_EXTENDED), &a);
	show("getattrlist, real", getattrlist(path, &al, &a, sizeof a, FSOPT_ATTR_CMN_EXTENDED | REAL), &a);
	show("getattrlistat, real", getattrlistat(AT_FDCWD, path, &al, &a, sizeof a, FSOPT_ATTR_CMN_EXTENDED | REAL), &a);
	show("fgetattrlist, real", fgetattrlist(fd, &al, &a, sizeof a, FSOPT_ATTR_CMN_EXTENDED | REAL), &a);
	close(fd);
}

static void entries(const char *dir, const char *const *want, uint64_t options, int kind) {
	struct attrlist al = wanted();
	al.commonattr |= ATTR_CMN_NAME | (kind ? ATTR_CMN_OBJTYPE : 0);
	static char buf[65536];
	printf("entries of %s%s%s\n", dir, options ? ", real" : "", kind ? "" : ", no kind");
	for (; *want; want++) {
		int fd = open(dir, O_RDONLY), n, found = 0;
		while (!found && (n = getattrlistbulk(fd, &al, buf, sizeof buf, options)) > 0) {
			char *at = buf;
			for (int i = 0; i < n; i++, at += *(uint32_t *)at) {
				// length, returned, name, dev, fsid, type, then what struct ids has after them
				attrreference_t ref;
				char *p = at + 4 + sizeof(attribute_set_t);
				memcpy(&ref, p, sizeof ref);
				if (strcmp(p + ref.attr_dataoffset, *want)) continue;
				struct ids a = {0};
				p += sizeof ref;
				memcpy(&a.dev, p, 12);
				memcpy(&a.obj, p + (kind ? 16 : 12), sizeof a - __builtin_offsetof(struct ids, obj));
				show(*want, 0, &a);
				found = 1;
				break;
			}
		}
		if (!found) printf("  %s: none, errno %d\n", *want, errno);
		close(fd);
	}
}

int main(void) {
	struct statfs s;
	statfs("/", &s), sysfs = s.f_fsid.val[0];
	statfs(DATA, &s), datafs = s.f_fsid.val[0];
	statfs("/System/Volumes/Preboot", &s), prefs = s.f_fsid.val[0];
	const char *paths[] = {"/", DATA, "/usr", "/usr/lib", DATA "/usr", "/usr/local", DATA "/usr/local", "/Users", DATA "/Users", "/System/Volumes", "/System/Volumes/Preboot"};
	for (unsigned i = 0; i < sizeof paths / sizeof *paths; i++) one(paths[i]);
	for (int i = 0; i < 4; i++) {
		uint64_t options = i & 1 ? REAL : 0;
		int kind = i < 2;
		entries("/", (const char *const[]){"usr", "Users", 0}, options, kind);
		entries("/usr", (const char *const[]){"lib", "local", 0}, options, kind);
		entries(DATA, (const char *const[]){"usr", "Users", 0}, options, kind);
		entries("/System/Volumes", (const char *const[]){"Data", "Preboot", 0}, options, kind);
	}
	return 0;
}
