// Whether a file is one to keep on the fast part of a disk (fsctl's HFSIOC_SET_HOTFILE_STATE,
// which Foundation says never of a directory it makes to replace an item by): of a directory
// and a file of the caller's, of every state and of what is none, of what is not there, of
// the system's files, of /dev, and of a file the caller may not read.
//
//   ipswrun latest tests/kernel/files/hotfile.c
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int fsctl(const char *, unsigned long, void *, unsigned int);
#define HFSIOC_SET_HOTFILE_STATE 0xc004682f

static void ask(const char *what, const char *path, unsigned value) {
	unsigned v = value;
	struct stat before, after;
	int there = lstat(path, &before);
	errno = 0;
	int r = fsctl(path, HFSIOC_SET_HOTFILE_STATE, &v, 0);
	int e = r ? errno : 0;
	const char *changed = "";
	if (!there && !lstat(path, &after) && (before.st_flags != after.st_flags || before.st_mode != after.st_mode)) {
		changed = ", and its flags or mode are others";
	}
	printf("%s, told %#x: %d errno %d, then %#x%s\n", what, value, r, e, v, changed);
}

int main(void) {
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/hotfile.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir)) {
		return 1;
	}
	char file[1100], link[1100], none[1100];
	snprintf(file, sizeof file, "%s/f", dir);
	snprintf(link, sizeof link, "%s/l", dir);
	snprintf(none, sizeof none, "%s/none", dir);
	fclose(fopen(file, "w"));
	symlink("f", link);
	static const unsigned states[] = {0, 1, 2, 3, 4, 5, 8, 0x10, 0x100, 0xffffffff};
	for (size_t i = 0; i < sizeof states / sizeof *states; i++) {
		ask("a directory", dir, states[i]);
	}
	for (size_t i = 0; i < 5; i++) {
		ask("a file", file, states[i]);
	}
	ask("a link to the file", link, 4);
	ask("nothing there", none, 4);
	errno = 0;
	int r = fsctl(dir, HFSIOC_SET_HOTFILE_STATE, NULL, 0);
	printf("of the directory, told from nowhere: %d errno %d\n", r, r ? errno : 0);
	ask("a program of the system's", "/usr/bin/true", 4);
	ask("a program of the system's", "/usr/bin/true", 0);
	ask("a directory of the system's", "/usr/bin", 1);
	ask("/dev", "/dev", 4);
	ask("/dev", "/dev", 0);
	ask("/dev/null", "/dev/null", 4);
	chmod(file, 0);
	ask("a file of the caller's of no mode", file, 4);
	unlink(link);
	unlink(file);
	rmdir(dir);
	return 0;
}
