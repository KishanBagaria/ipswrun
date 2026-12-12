// Read-only on a Mac. Only exercise directory mutations in an isolated
// guest, and never address a boot daemon's own directory.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
	const char *root = "/System/Volumes/Preboot";
	struct stat st, system;
	struct statfs fs;
	if (stat(root, &st) || stat("/", &system) || statfs(root, &fs)) return 1;
	printf("owner %d:%d mode %o separate %d mounted %d writable %d\n",
	    st.st_uid, st.st_gid, st.st_mode & 0777, st.st_dev != system.st_dev,
	    !strcmp(fs.f_mntonname, root), !(fs.f_flags & MNT_RDONLY));
	DIR *dir = opendir(root);
	if (!dir) return 2;
	int graft = 0;
	for (struct dirent *e; (e = readdir(dir));)
		if (!strcmp(e->d_name, "Cryptexes")) graft++;
	printf("graft directories %d\n", graft);
	closedir(dir);
	if (argc != 2 || strcmp(argv[1], "--guest-only")) return 0;
	if (geteuid() || access("/emu/guest", F_OK)) return 3;
	int fd = open(root, O_RDONLY | O_DIRECTORY);
	if (fd < 0) return 4;
	char sub[64];
	snprintf(sub, sizeof sub, "ipswrun-check-%d", getpid());
	if (mkdirat(fd, sub, 0705)) return 5;
	int duplicate = mkdirat(fd, sub, 0705);
	int err = errno;
	struct stat child;
	if (fstatat(fd, sub, &child, 0)) return 6;
	printf("duplicate %d errno %d owner %d:%d mode %o same volume %d\n",
	    duplicate, err, child.st_uid, child.st_gid, child.st_mode & 0777, child.st_dev == st.st_dev);
	if (unlinkat(fd, sub, AT_REMOVEDIR)) return 7;
	return close(fd);
}
