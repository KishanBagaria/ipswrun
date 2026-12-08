// The calls of before a file's number had 64 bits, which no library calls any more and the
// kernel still answers: stat, lstat, fstat, fstatat and the three that also tell of a file's
// security, statfs, fstatfs, getfsstat and getdirentries. Each is held against the call that
// came after it, of the same file, and its structure against how much of it is written. It
// prints the same natively on a Mac as under ipswrun.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

// The structures of then, as a 64-bit process has them.
struct oldstat {
	int32_t dev;
	uint32_t ino;
	uint16_t mode, nlink;
	uint32_t uid, gid;
	int32_t rdev;
	struct timespec atime, mtime, ctime;
	int64_t size, blocks;
	int32_t blksize;
	uint32_t flags, gen;
	int32_t lspare;
	int64_t qspare[2];
};

struct oldstatfs {
	short otype, oflags;
	long bsize, iosize, blocks, bfree, bavail, files, ffree;
	fsid_t fsid;
	uid_t owner;
	short reserved1, type;
	long flags, reserved2[2];
	char fstypename[15], mntonname[90], mntfromname[90], reserved3;
	long reserved4[4];
};

struct olddirent {
	uint32_t ino;
	uint16_t reclen;
	uint8_t type, namlen;
	char name[];
};

static unsigned char buf[8192];

static const char *said(long r) {
	static char text[8][64];
	static int next;
	char *t = text[next++ % 8];
	if (r < 0)
		snprintf(t, 64, "-1 (%s)", strerror(errno));
	else
		snprintf(t, 64, "%ld", r);
	return t;
}

// written is how many bytes of the buffer, filled before the call, were written.
static int written(void) {
	int n = sizeof buf;
	while (n > 0 && buf[n - 1] == 0xaa)
		n--;
	return n;
}

static void fill(void) { memset(buf, 0xaa, sizeof buf); }

// same says whether a status of then is the one of now, of the same file.
static const char *same(const struct stat *now) {
	struct oldstat old;
	memcpy(&old, buf, sizeof old);
	int ok = old.dev == now->st_dev && old.ino == (uint32_t)now->st_ino && old.mode == now->st_mode && old.nlink == now->st_nlink && old.uid == now->st_uid &&
	         old.gid == now->st_gid && old.rdev == now->st_rdev && old.mtime.tv_sec == now->st_mtimespec.tv_sec && old.mtime.tv_nsec == now->st_mtimespec.tv_nsec &&
	         old.ctime.tv_sec == now->st_ctimespec.tv_sec && old.size == now->st_size && old.blocks == now->st_blocks && old.blksize == now->st_blksize &&
	         old.flags == now->st_flags && old.gen == now->st_gen && old.lspare == 0 && old.qspare[0] == 0 && old.qspare[1] == 0;
	return ok ? "as stat64 has it" : "NOT as stat64 has it";
}

static const char *samefs(const struct statfs *now, const struct oldstatfs *old) {
	int ok = old->otype == 0 && old->oflags == 0 && old->bsize == now->f_bsize && old->iosize == now->f_iosize && old->blocks == (long)now->f_blocks &&
	         old->files == (long)now->f_files && old->fsid.val[0] == now->f_fsid.val[0] && old->fsid.val[1] == now->f_fsid.val[1] && old->owner == now->f_owner &&
	         old->reserved1 == (short)now->f_fssubtype && old->type == (short)now->f_type && old->flags == now->f_flags && !strcmp(old->fstypename, now->f_fstypename) &&
	         !strncmp(old->mntonname, now->f_mntonname, 89) && !strncmp(old->mntfromname, now->f_mntfromname, 89);
	return ok ? "as statfs64 has it" : "NOT as statfs64 has it";
}

int main(void) {
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/oldcalls.%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	if (mkdir(dir, 0700) || chdir(dir))
		return 1;
	int fd = open("file", O_CREAT | O_RDWR, 0640);
	write(fd, "hello", 5);
	symlink("file", "link");
	mkdir("dir", 0755);
	close(open("dir/a", O_CREAT, 0600));
	close(open("dir/bb", O_CREAT, 0600));
	close(open("dir/cc", O_CREAT, 0600));
	int dfd = open("dir", O_RDONLY);
	int pipes[2];
	pipe(pipes);
	struct stat now;
	printf("a status of then is %zu bytes, a volume's %zu\n", sizeof(struct oldstat), sizeof(struct oldstatfs));

	// The status of a file.
	fill(), stat("file", &now);
	printf("stat of a file: %s", said(syscall(188, "file", buf)));
	printf(", %d bytes, %s\n", written(), same(&now));
	fill(), stat("link", &now);
	printf("stat of a link: %s", said(syscall(188, "link", buf)));
	printf(", %d bytes, %s\n", written(), same(&now));
	fill(), lstat("link", &now);
	printf("lstat of a link: %s", said(syscall(190, "link", buf)));
	printf(", %d bytes, %s\n", written(), same(&now));
	fill(), fstat(fd, &now);
	printf("fstat of a file: %s", said(syscall(189, fd, buf)));
	printf(", %d bytes, %s\n", written(), same(&now));
	fill(), fstat(pipes[0], &now);
	printf("fstat of a pipe: %s", said(syscall(189, pipes[0], buf)));
	printf(", %d bytes, %s\n", written(), same(&now));
	fill(), stat("/dev/null", &now);
	printf("stat of /dev/null: %s", said(syscall(188, "/dev/null", buf)));
	printf(", %d bytes, %s\n", written(), same(&now));
	fill(), lstat("link", &now);
	printf("fstatat of a link, not followed: %s", said(syscall(469, AT_FDCWD, "link", buf, AT_SYMLINK_NOFOLLOW)));
	printf(", %d bytes, %s\n", written(), same(&now));
	fill(), stat("dir/bb", &now);
	printf("fstatat from a directory: %s", said(syscall(469, dfd, "bb", buf, 0)));
	printf(", %d bytes, %s\n", written(), same(&now));
	printf("fstatat from a file: %s\n", said(syscall(469, fd, "bb", buf, 0)));
	printf("stat of nothing: %s\n", said(syscall(188, "nothing", buf)));
	printf("stat to nowhere: %s\n", said(syscall(188, "file", 0)));
	printf("stat of nothing to nowhere: %s\n", said(syscall(188, "nothing", 0)));
	printf("fstat of no descriptor: %s\n", said(syscall(189, 99, buf)));
	printf("fstat to nowhere: %s\n", said(syscall(189, fd, 0)));

	// And of its security.
	unsigned char security[256];
	long size = sizeof security;
	fill(), stat("file", &now);
	printf("stat_extended, of no security: %s", said(syscall(279, "file", buf, 0, 0)));
	printf(", %d bytes, %s\n", written(), same(&now));
	memset(security, 0xbb, sizeof security), fill();
	printf("stat_extended: %s", said(syscall(279, "file", buf, security, &size)));
	printf(", %d bytes, %s, security of %ld bytes that starts %02x%02x%02x%02x\n", written(), same(&now), size, security[0], security[1], security[2], security[3]);
	size = 8, fill();
	printf("stat_extended with little room: %s", said(syscall(279, "file", buf, security, &size)));
	printf(", %d bytes, security of %ld bytes\n", written(), size);
	printf("stat_extended with no size: %s\n", said(syscall(279, "file", buf, security, 0)));
	size = sizeof security, fill(), lstat("link", &now);
	printf("lstat_extended of a link: %s", said(syscall(280, "link", buf, security, &size)));
	printf(", %d bytes, %s, security of %ld bytes\n", written(), same(&now), size);
	size = sizeof security, fill(), fstat(fd, &now);
	printf("fstat_extended: %s", said(syscall(281, fd, buf, security, &size)));
	printf(", %d bytes, %s, security of %ld bytes\n", written(), same(&now), size);
	size = sizeof security;
	printf("fstat_extended of a pipe: %s", said(syscall(281, pipes[0], buf, security, &size)));
	printf(", security of %ld bytes\n", size);
	printf("fstat_extended of no descriptor: %s\n", said(syscall(281, 99, buf, security, &size)));

	// The volume a file is on.
	struct statfs fs;
	struct oldstatfs old;
	fill(), statfs(".", &fs);
	printf("statfs: %s", said(syscall(157, ".", buf)));
	memcpy(&old, buf, sizeof old);
	printf(", %d bytes, %s\n", written(), samefs(&fs, &old));
	fill(), statfs("/", &fs);
	printf("statfs of the root: %s", said(syscall(157, "/", buf)));
	memcpy(&old, buf, sizeof old);
	printf(", %d bytes, %s, of kind %d\n", written(), samefs(&fs, &old), old.type);
	fill(), statfs("/dev", &fs);
	printf("statfs of /dev: %s", said(syscall(157, "/dev", buf)));
	memcpy(&old, buf, sizeof old);
	printf(", %d bytes, %s, %s on %s from %s\n", written(), samefs(&fs, &old), old.fstypename, old.mntonname, old.mntfromname);
	fill(), fstatfs(fd, &fs);
	printf("fstatfs: %s", said(syscall(158, fd, buf)));
	memcpy(&old, buf, sizeof old);
	printf(", %d bytes, %s\n", written(), samefs(&fs, &old));
	printf("statfs of nothing: %s\n", said(syscall(157, "nothing", buf)));
	printf("statfs to nowhere: %s\n", said(syscall(157, ".", 0)));
	printf("fstatfs of no descriptor: %s\n", said(syscall(158, 99, buf)));
	printf("fstatfs of a pipe: %s\n", said(syscall(158, pipes[0], buf)));

	// The volumes there are.
	int count = getfsstat(NULL, 0, MNT_NOWAIT);
	struct statfs first;
	getfsstat(&first, sizeof first, MNT_NOWAIT);
	printf("getfsstat with no buffer: %s\n", syscall(18, 0, 0, MNT_NOWAIT) == count ? "as many as getfsstat64 says" : "NOT as many as getfsstat64 says");
	fill();
	printf("getfsstat with room for one but a byte: %s", said(syscall(18, buf, sizeof old - 1, MNT_NOWAIT)));
	printf(", %d bytes\n", written());
	fill();
	printf("getfsstat with room for one: %s", said(syscall(18, buf, sizeof old, MNT_NOWAIT)));
	memcpy(&old, buf, sizeof old);
	printf(", %d bytes, %s, on %s\n", written(), samefs(&first, &old), old.mntonname);
	fill();
	printf("getfsstat with room for one and all but a byte of another: %s", said(syscall(18, buf, 2 * sizeof old - 1, MNT_NOWAIT)));
	printf(", %d bytes\n", written());
	printf("getfsstat with room for many: %s\n", syscall(18, buf, sizeof buf, MNT_NOWAIT) == (count < 24 ? count : 24) ? "all of them" : "NOT all of them");
	printf("getfsstat with flags there are not: %s\n", syscall(18, 0, 0, 0x40) == count ? "all of them" : "NOT all of them");
	printf("getfsstat of a size below nothing: %s\n", said(syscall(18, buf, -5, MNT_NOWAIT)));
	printf("getfsstat to where nothing is: %s\n", said(syscall(18, 1, sizeof old, MNT_NOWAIT)));

	// The names in a directory. They come in no order that is the same everywhere: they are
	// counted, and each one's length held against its name.
	long base = -1, got;
	int names = 0, bytes = 0, wrong = 0, kinds[16] = {0};
	fill();
	while ((got = syscall(196, dfd, buf, 1024, &base)) > 0) {
		if (names == 0)
			printf("getdirentries from the start: read from %ld\n", base);
		for (long at = 0; at < got;) {
			struct olddirent *e = (struct olddirent *)(buf + at);
			if (e->reclen != ((8 + e->namlen + 1 + 3) & ~3) || strlen(e->name) != e->namlen || e->ino == 0)
				wrong++;
			names++, bytes += e->reclen, kinds[e->type & 15]++;
			at += e->reclen;
		}
	}
	printf("getdirentries: %d names in %d bytes, %d directories and %d files, %d wrong, then %s\n", names, bytes, kinds[DT_DIR], kinds[DT_REG], wrong, said(got));
	lseek(dfd, 0, SEEK_SET);
	printf("getdirentries from the start with room for one name: %s\n", said(syscall(196, dfd, buf, 23, &base)));
	printf("getdirentries from the start with room for two: %s\n", said(syscall(196, dfd, buf, 24, &base)));
	printf("getdirentries then with room for one: %s\n", said(syscall(196, dfd, buf, 12, &base)));
	printf("getdirentries then with room for none: %s\n", said(syscall(196, dfd, buf, 11, &base)));
	printf("getdirentries then with room for one and more: %s\n", said(syscall(196, dfd, buf, 23, &base)));
	lseek(dfd, 0, SEEK_SET);
	printf("getdirentries with nowhere to say from where: %s\n", said(syscall(196, dfd, buf, 1024, 0)));
	printf("getdirentries of a file: %s\n", said(syscall(196, fd, buf, 1024, &base)));
	printf("getdirentries of a pipe: %s\n", said(syscall(196, pipes[0], buf, 1024, &base)));
	printf("getdirentries of no descriptor: %s\n", said(syscall(196, 99, buf, 1024, &base)));
	printf("getdirentries64 of a file: %s\n", said(syscall(344, fd, buf, 1024, &base)));
	printf("getdirentries64 of a pipe: %s\n", said(syscall(344, pipes[0], buf, 1024, &base)));
	lseek(dfd, 0, SEEK_SET);
	printf("getdirentries64 with room for no name: %s\n", said(syscall(344, dfd, buf, 8, &base)));
	return 0;
}
