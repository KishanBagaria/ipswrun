// A PTY adds one replica device to the devfs backing and mounted trees.
// 32 replicas make a whole number of 512-byte blocks on arm64.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
	DIR *d = opendir("/dev");
	if (!d) return 1;
	int listed = 0;
	for (struct dirent *e; (e = readdir(d));)
		if (!strcmp(e->d_name, "ptmx") && e->d_type == DT_CHR) listed++;
	closedir(d);
	struct stat node, fd, next;
	struct statfs before, during, after, byfd;
	if (statfs("/dev", &before) || lstat("/dev/ptmx", &node)) return 2;
	printf("ptmx: listed %d mode %o uid %u gid %u access %d\n", listed,
	       node.st_mode, node.st_uid, node.st_gid, access("/dev/ptmx", R_OK | W_OK));
	int pty[32];
	for (unsigned i = 0; i < 32; i++) {
		pty[i] = open("/dev/ptmx", O_RDWR | O_NOCTTY);
		if (pty[i] < 0) return 3;
	}
	if (fstat(pty[0], &fd) || stat("/dev/ptmx", &next) ||
	    statfs("/dev/ptmx", &during) || fstatfs(pty[0], &byfd)) return 4;
	printf("clone: first %d next %d same inode %d\n", fd.st_rdev == node.st_rdev,
	       fd.st_rdev != next.st_rdev, fd.st_ino == node.st_ino && node.st_ino == next.st_ino);
	printf("volume: %s %s block size %u nonempty %d same counts %d\n",
	       during.f_fstypename, byfd.f_fstypename, during.f_bsize,
	       before.f_blocks > 0 && before.f_files > 0,
	       during.f_files == byfd.f_files && during.f_blocks == byfd.f_blocks);
	printf("growth: %llu nodes %llu blocks\n", during.f_files - before.f_files,
	       during.f_blocks - before.f_blocks);
	for (unsigned i = 0; i < 32; i++) close(pty[i]);
	if (statfs("/dev", &after)) return 5;
	printf("restored: %d\n", before.f_files == after.f_files && before.f_blocks == after.f_blocks);
	return 0;
}
