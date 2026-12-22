// The data volume's own root (/System/Volumes/Data) as root (run with --root): what a listing of
// it has of the paths the release's firmlinks put there, and what root may make in it, as
// Spotlight makes its .Spotlight-V100 there: a directory that is on the data volume and on no
// path of the system volume's; and the folders of the volume's own on the way to the firmlinks
// beneath them (usr for /usr/local, System and System/Library for /System/Library/AssetsV2),
// which the volume has as the release's template does and has nothing else of System in. It
// prints the same as root on a Mac as under ipswrun.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <unistd.h>

#define DATA "/System/Volumes/Data"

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

static void firmlinked(const char *name) {
	char data[PATH_MAX], merged[PATH_MAX];
	struct stat a, b;
	snprintf(data, sizeof data, DATA "/%s", name);
	snprintf(merged, sizeof merged, "/%s", name);
	uint64_t entry = listed(DATA, name);
	if (stat(data, &a) || stat(merged, &b)) {
		printf("%s: %s\n", name, strerror(errno));
		return;
	}
	printf("%s: listed %s; %s as /%s\n", name, entry == a.st_ino ? "as stat says" : entry ? "another number" : "not there",
	       a.st_ino == b.st_ino && a.st_dev == b.st_dev ? "the same" : "another", name);
}

static const char *result(int r) { return r ? strerror(errno) : "done"; }

static void folder(const char *name) {
	char path[PATH_MAX];
	struct stat st;
	snprintf(path, sizeof path, DATA "/%s", name);
	if (stat(path, &st)) {
		printf("%s: %s\n", name, strerror(errno));
		return;
	}
	printf("%s: mode %o, owner %u:%u, flags %#x\n", name, st.st_mode, st.st_uid, st.st_gid, st.st_flags);
}

static void names(const char *name) {
	char path[PATH_MAX];
	snprintf(path, sizeof path, DATA "/%s", name);
	DIR *d = opendir(path);
	struct dirent *e;
	printf("%s holds:", name);
	while (d && (e = readdir(d)))
		if (strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
			printf(" %s", e->d_name);
	printf("%s\n", d ? "" : strerror(errno));
	if (d)
		closedir(d);
}

int main(void) {
	firmlinked("Users");
	firmlinked("Library");
	firmlinked("private");
	folder("usr");
	folder("System");
	folder("System/Library");
	names("System");
	folder("System/Volumes");

	struct stat root, st;
	stat("/", &root);
	char name[64], path[PATH_MAX], merged[PATH_MAX];
	snprintf(name, sizeof name, "datarootroot-%d", getpid());
	snprintf(path, sizeof path, DATA "/%s", name);
	snprintf(merged, sizeof merged, "/%s", name);

	// As Spotlight makes it: by the root opened so that no link is followed.
	int dir = open(DATA, O_NOFOLLOW_ANY | O_DIRECTORY | O_EVTONLY | O_NONBLOCK);
	printf("open: %s\n", dir < 0 ? strerror(errno) : "done");
	printf("mkdirat: %s\n", result(mkdirat(dir, name, 0700)));
	if (stat(path, &st) == 0)
		printf("  stat: mode %o, owner %u:%u, device %s\n", st.st_mode, st.st_uid, st.st_gid, st.st_dev == root.st_dev ? "the root's" : "another");
	else
		printf("  stat: %s\n", strerror(errno));
	printf("  listed: %s\n", listed(DATA, name) == st.st_ino ? "as stat says" : "not as stat says");
	printf("  stat as /%s: %s\n", "<name>", stat(merged, &st) ? strerror(errno) : "there");
	printf("mkdirat again: %s\n", result(mkdirat(dir, name, 0700)));
	printf("mkdir as /<name>: %s\n", result(mkdir(merged, 0700)));
	seteuid(-2);
	char other[PATH_MAX];
	snprintf(other, sizeof other, "%s-nobody", path);
	printf("mkdir as nobody: %s\n", result(mkdir(other, 0700)));
	printf("mkdir in System as nobody: %s\n", result(mkdir(DATA "/System/datarootroot-nobody", 0700)));
	seteuid(0);
	printf("rmdir: %s\n", result(rmdir(path)));
	printf("  stat: %s\n", stat(path, &st) ? strerror(errno) : "there");
	close(dir);
	return 0;
}
