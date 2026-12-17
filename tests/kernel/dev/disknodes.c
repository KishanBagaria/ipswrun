// A disk's device nodes, /dev/disk0 and /dev/rdisk0, as root and then as a user: what stat says
// of them, what the disk's driver answers of its size and kind, a read of its raw node, and who
// may open them (one not of the group operator, as root is, may not), and that /dev/null, of
// the kernel's mem device, whose entry in the character switch says it is a disk (D_DISK), is
// none: it takes what is written to it. It only reads disks. It prints
// the same natively on a Mac as under ipswrun with --restore-disk (whose disk0 is of another size,
// which is not printed).
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/disk.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <grp.h>

#ifndef DKIOCSETBLOCKSIZE
#define DKIOCSETBLOCKSIZE _IOW('d', 24, uint32_t) // sys/disk.h, for the kernel alone
#endif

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

static void described(const char *path) {
	struct stat st;
	if (stat(path, &st) != 0) {
		printf("%s: stat %s\n", path, said(-1));
		return;
	}
	printf("%s: %s %o, owner %u, group %u, device %d,%d, I/O size %d, changed when modified %d, read since %d, born %ld\n", path,
	       S_ISBLK(st.st_mode) ? "block" : S_ISCHR(st.st_mode) ? "character" : "other", st.st_mode & 07777,
	       st.st_uid, st.st_gid, major(st.st_rdev), minor(st.st_rdev), st.st_blksize,
	       st.st_mtime == st.st_ctime, st.st_atime >= st.st_mtime, (long)st.st_birthtime);
}

static void asked(const char *path) {
	int fd = open(path, O_RDONLY);
	printf("%s: open to read %s\n", path, said(fd));
	if (fd < 0)
		return;
	int type = -1;
	uint32_t block = 0;
	uint64_t count = 0;
	printf("  FIODTYPE %s, %d\n", said(ioctl(fd, FIODTYPE, &type)), type);
	printf("  DKIOCGETBLOCKSIZE %s, %u\n", said(ioctl(fd, DKIOCGETBLOCKSIZE, &block)), block);
	printf("  DKIOCGETBLOCKCOUNT %s, some %d\n", said(ioctl(fd, DKIOCGETBLOCKCOUNT, &count)), count > 0);
	printf("  DKIOCSETBLOCKSIZE %s\n", said(ioctl(fd, DKIOCSETBLOCKSIZE, &block)));
	printf("  lseek to the end %s\n", said(lseek(fd, 0, SEEK_END)));
	printf("  flock %s, %s\n", said(flock(fd, LOCK_EX | LOCK_NB)), said(flock(fd, LOCK_UN)));
	if (path[5] == 'r') {
		static char buf[4096];
		printf("  pread of a block %s\n", said(pread(fd, buf, block, 0)));
		printf("  pread of a block, not at one %s\n", said(pread(fd, buf, block, 1)));
		printf("  pread of part of a block %s\n", said(pread(fd, buf, block / 2, 0)));
		printf("  pread past the end %s\n", said(pread(fd, buf, block, (off_t)(count * block))));
		printf("  read %s, lseek %s\n", said(read(fd, buf, block)), said(lseek(fd, 0, SEEK_CUR)));
	}
	printf("  write %s\n", said(write(fd, "", 1)));
	close(fd);
}

int main(void) {
	int null = open("/dev/null", O_WRONLY);
	printf("/dev/null: open to write %s", said(null));
	printf(", write %s\n", said(write(null, "", 1)));
	close(null);
	described("/dev/disk0");
	described("/dev/rdisk0");
	asked("/dev/disk0");
	asked("/dev/rdisk0");
	gid_t staff = 20;
	if (setgroups(1, &staff) != 0 || setgid(20) != 0 || setuid(501) != 0) {
		printf("setgroups, setgid, setuid %s\n", said(-1));
		return 1;
	}
	printf("as a user of the group staff alone:\n");
	printf("/dev/rdisk0: open to read %s\n", said(open("/dev/rdisk0", O_RDONLY)));
	printf("/dev/disk0: open to read %s\n", said(open("/dev/disk0", O_RDONLY)));
	// What is refused before who may open it is asked.
	printf("/dev/rdisk0: open to read and write at once %s\n", said(open("/dev/rdisk0", O_ACCMODE)));
	printf("/dev/rdisk0/: open to read %s\n", said(open("/dev/rdisk0/", O_RDONLY)));
	printf("/dev/rdisk0: open as a directory %s\n", said(open("/dev/rdisk0", O_RDONLY | O_DIRECTORY)));
	printf("/dev/rdisk0: open to make it %s\n", said(open("/dev/rdisk0", O_RDONLY | O_CREAT | O_EXCL, 0600)));
	printf("/dev/rdisk0: open to make it as a directory %s\n", said(open("/dev/rdisk0", O_RDONLY | O_CREAT | O_DIRECTORY, 0600)));
	return 0;
}
