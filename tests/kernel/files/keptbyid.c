// Run twice with the same --data directory. The first run makes a folder with a file, a
// symbolic link and a folder in it, and prints where, with their numbers; the second asks for
// each by its number alone, before it has looked at any, as a program that kept the numbers in
// a file of its own does (Spotlight's index).
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/fsgetpath.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

// /private/tmp is cleared at boot on macOS.
#define PREFIX "/private/var/tmp/keptbyid."

static const char *names[] = {"", "/file", "/link", "/sub", "/sub/deep"};

int main(int argc, char **argv) {
	struct stat st;
	char path[1024], out[1024], dir[] = PREFIX "XXXXXX";
	if (argc == 1) {
		if (!mkdtemp(dir) || chdir(dir)) return 1;
		int fd = open("file", O_CREAT | O_EXCL | O_RDWR, 0600);
		if (fd < 0 || close(fd) || symlink("nowhere", "link") || mkdir("sub", 0700)) return 2;
		if ((fd = open("sub/deep", O_CREAT | O_EXCL | O_RDWR, 0600)) < 0 || close(fd)) return 3;
		printf("%s", dir);
		for (int i = 0; i < 5; i++) {
			snprintf(path, sizeof path, "%s%s", dir, names[i]);
			if (lstat(path, &st)) return 4;
			printf(" %llu", (unsigned long long)st.st_ino);
		}
		puts("");
		return 0;
	}
	char *at = argv[1];
	char *root = strsep(&at, " ");
	if (argc != 2 || strlen(root) != sizeof dir - 1 || strncmp(root, PREFIX, sizeof PREFIX - 1) ||
	    strchr(root + sizeof PREFIX - 1, '/')) return 5;
	struct statfs vol;
	if (statfs("/private/var", &vol) || stat("/private/var", &st)) return 6;
	unsigned long long ids[5];
	for (int i = 0; i < 5; i++) {
		if (!at) return 7;
		ids[i] = strtoull(strsep(&at, " "), NULL, 10);
	}
	int mac = !access("/Users", F_OK); // /.vol on an iPhone was not measured
	// The deepest first, so that none is found through one already asked of.
	for (int i = 4; i >= 0; i--) {
		int ok = fsgetpath(out, sizeof out, &vol.f_fsid, ids[i]) > 0;
		printf("%s by fsgetpath: %s\n", names[i], !ok ? strerror(errno) :
			strncmp(out, root, strlen(root)) ? "elsewhere" : out + strlen(root));
		if (!mac) continue;
		snprintf(path, sizeof path, "/.vol/%d/%llu", st.st_dev, ids[i]);
		struct stat by;
		ok = !lstat(path, &by);
		printf("%s by /.vol: %s\n", names[i], !ok ? strerror(errno) : by.st_ino == ids[i] ? "found" : "another");
	}
	// A folder renamed: what is in it is found under its new name.
	char to[1024];
	snprintf(path, sizeof path, "%s/sub", root);
	snprintf(to, sizeof to, "%s/moved", root);
	if (rename(path, to)) return 8;
	int ok = fsgetpath(out, sizeof out, &vol.f_fsid, ids[4]) > 0;
	printf("moved: %s\n", ok ? out + strlen(root) : strerror(errno));
	snprintf(path, sizeof path, "%s/moved/deep", root);
	if (unlink(path)) return 9;
	ok = fsgetpath(out, sizeof out, &vol.f_fsid, ids[4]) > 0;
	printf("removed: %s\n", ok ? out + strlen(root) : strerror(errno));
	snprintf(path, sizeof path, "%s/file", root);
	if (unlink(path)) return 10;
	snprintf(path, sizeof path, "%s/link", root);
	return unlink(path) || rmdir(to) || rmdir(root);
}
