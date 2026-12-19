// What a Mac has of its cryptexes, grafted on the Preboot volume: Safari in the App cryptex's,
// by the system volume's link to it, and a framework of the OS cryptex's read through the links
// in it (Resources, to Versions/Current/Resources). A file reached through those links is the
// one of the cryptex, on Preboot, whatever it is named by.
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <unistd.h>

static int names(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static void list(const char *path) {
	char *seen[64];
	int n = 0;
	DIR *dir = opendir(path);
	if (!dir) {
		printf("%s: not listed\n", path);
		return;
	}
	for (struct dirent *e; (e = readdir(dir)) && n < 64;)
		if (e->d_name[0] != '.') seen[n++] = strdup(e->d_name);
	closedir(dir);
	qsort(seen, n, sizeof *seen, names);
	printf("%s:", path);
	for (int i = 0; i < n; i++) printf(" %s", seen[i]);
	printf("\n");
}

static void kind(const char *path) {
	struct stat st;
	if (stat(path, &st)) {
		printf("%s: not there\n", path);
		return;
	}
	char head[8] = {0};
	int fd = open(path, O_RDONLY);
	if (S_ISREG(st.st_mode) && fd >= 0 && read(fd, head, 6) == 6)
		printf("%s: a file that begins %s\n", path, strncmp(head, "bplist", 6) ? strncmp(head, "<?xml", 5) ? "otherwise" : "<?xml" : "bplist");
	else
		printf("%s: %s\n", path, S_ISDIR(st.st_mode) ? "a directory" : "other");
	if (fd >= 0) close(fd);
}

// where says of a file named through links which volume statfs, stat and its open descriptor put
// it on, whether it is the same file as by its own path, and the path F_GETPATH gives.
static void where(const char *path, const char *real) {
	struct stat st, own, fst;
	struct statfs fs, ffs;
	char got[MAXPATHLEN] = "";
	int fd = open(path, O_RDONLY);
	if (stat(path, &st) || stat(real, &own) || statfs(path, &fs) || fd < 0 || fstat(fd, &fst) || fstatfs(fd, &ffs) || fcntl(fd, F_GETPATH, got)) {
		printf("%s: not there\n", path);
		if (fd >= 0) close(fd);
		return;
	}
	close(fd);
	printf("%s: on %s, open on %s, %s, at %s\n", path, fs.f_mntonname, ffs.f_mntonname,
	       st.st_dev == own.st_dev && st.st_ino == own.st_ino && fst.st_dev == own.st_dev && fst.st_ino == own.st_ino ? "the same file" : "another file", got);
}

int main(void) {
	char link[256];
	ssize_t n = readlink("/Applications/Safari.app", link, sizeof link - 1);
	printf("/Applications/Safari.app: a link to %.*s\n", n < 0 ? 0 : (int)n, link);
	list("/System/Volumes/Preboot/Cryptexes/App");
	list("/System/Cryptexes/App/System/Applications");
	kind("/Applications/Safari.app");
	kind("/Applications/Safari.app/Contents/Info.plist");
	kind("/Applications/Safari.app/Contents/MacOS/Safari");
	kind("/System/Cryptexes/App/System/Library/LaunchAgents/com.apple.SafariLaunchAgent.plist");
	kind("/System/Library/PrivateFrameworks/Safari.framework/Resources/Info.plist");
	kind("/System/Library/Frameworks/WebKit.framework/Resources/Info.plist");
	kind("/System/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/Versions/Current/XPCServices");
	const char *app = "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app";
	where("/Applications/Safari.app", app);
	where("/Applications/Safari.app/Contents/Info.plist", "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/Info.plist");
	where("/System/Cryptexes/App/System/Applications/Safari.app/Contents/Info.plist", "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/Info.plist");
	where("/System/Library/Frameworks/WebKit.framework/Resources/Info.plist", "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/Versions/A/Resources/Info.plist");
	where("/usr/bin/tar", "/usr/bin/bsdtar");
	return 0;
}
