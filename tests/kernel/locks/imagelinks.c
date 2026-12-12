// APFS hard links name a single vnode. O_SYMLINK names a separate
// vnode from the one reached by following the symbolic link.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define ZONE "/usr/share/zoneinfo.default"
#define PLIST "/System/Library/CoreServices/.SystemVersionPlatform.plist"

static int whole(int fd, int op) {
	return flock(fd, op | LOCK_NB) ? errno : 0;
}

static int range(int fd, int cmd, short type) {
	struct flock lock = {.l_type = type, .l_whence = SEEK_SET, .l_len = 1};
	if (fcntl(fd, cmd, &lock)) return -errno;
	return cmd == F_OFD_GETLK ? lock.l_type : 0;
}

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	int a = open(ZONE "/GMT", O_RDONLY), b = open(ZONE "/Greenwich", O_RDONLY);
	int c = open(ZONE "/UTC", O_RDONLY);
	struct stat x, y, z;
	if (fstat(a, &x) || fstat(b, &y) || fstat(c, &z)) return 1;
	printf("same file %d, distinct file %d\n", x.st_ino == y.st_ino, x.st_ino != z.st_ino);
	DIR *dir = opendir(ZONE);
	if (!dir) return 2;
	int matches = 0;
	struct dirent *entry;
	while ((entry = readdir(dir))) {
		if (!strcmp(entry->d_name, "GMT") || !strcmp(entry->d_name, "Greenwich"))
			matches += entry->d_ino == x.st_ino;
	}
	closedir(dir);
	printf("matching directory entries %d\n", matches);
	if (whole(a, LOCK_EX)) return 3;
	printf("alias %d, other %d\n", whole(b, LOCK_SH), whole(c, LOCK_SH));
	close(c);
	if (whole(a, LOCK_UN) || whole(b, LOCK_UN)) return 4;
	if (range(a, F_SETLK, F_RDLCK)) return 5;
	printf("process lock via alias %d\n", range(b, F_OFD_GETLK, F_WRLCK));
	close(b);
	printf("after alias close %d\n", range(a, F_OFD_GETLK, F_WRLCK));
	b = open(ZONE "/Greenwich", O_RDONLY);
	if (range(a, F_OFD_SETLK, F_RDLCK)) return 6;
	printf("open file lock via alias %d\n", range(b, F_OFD_GETLK, F_WRLCK));
	close(a);
	close(b);
	a = open(PLIST, O_RDONLY | O_SYMLINK);
	b = open(PLIST, O_RDONLY | O_SYMLINK);
	c = open(PLIST, O_RDONLY);
	if (fstat(a, &x) || lstat(PLIST, &y) || fstat(c, &z)) return 7;
	printf("link identity %d, distinct target %d\n", x.st_ino == y.st_ino, x.st_ino != z.st_ino);
	if (whole(a, LOCK_EX)) return 8;
	printf("link %d, target %d\n", whole(b, LOCK_SH), whole(c, LOCK_SH));
	if (whole(a, LOCK_UN) || whole(b, LOCK_UN)) return 9;
	printf("link range %d\n", range(a, F_SETLK, F_RDLCK));
	printf("link query %d\n", range(b, F_OFD_GETLK, F_WRLCK));
	close(a);
	close(b);
	close(c);
	if (lstat("/etc", &x) || !(dir = opendir("/"))) return 10;
	matches = 0;
	while ((entry = readdir(dir))) {
		if (!strcmp(entry->d_name, "etc"))
			matches += entry->d_type == DT_LNK && entry->d_ino == x.st_ino;
	}
	closedir(dir);
	printf("matching root link %d\n", matches);
	return 0;
}
