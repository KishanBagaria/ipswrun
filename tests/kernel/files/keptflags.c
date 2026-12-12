// Run twice with the same --data directory. Pass the path printed by
// the first process to a fresh machine, without relying on a snapshot.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// /private/tmp is cleared at boot on macOS.
#define PREFIX "/private/var/tmp/keptflags."

static int show(const char *path) {
	struct stat st;
	if (lstat(path, &st)) return -1;
	printf("%s: %#x\n", path, st.st_flags);
	return 0;
}

int main(int argc, char **argv) {
	char dir[] = PREFIX "XXXXXX";
	if (argc == 1) {
		if (!mkdtemp(dir) || chdir(dir)) return 1;
		int fd = open("original", O_CREAT | O_EXCL | O_RDWR, 0600);
		if (fd < 0 || fchflags(fd, UF_OPAQUE) || close(fd)) return 2;
		if (rename("original", "file") || link("file", "alias")) return 3;
		if (symlink("file", "link") || lchflags("link", UF_HIDDEN)) return 4;
		if (mkdir("subdir", 0700) || chflags("subdir", UF_NODUMP)) return 5;
		puts(dir);
		return 0;
	}
	if (argc != 2 || strlen(argv[1]) != sizeof dir - 1 ||
	    strncmp(argv[1], PREFIX, sizeof PREFIX - 1) || strchr(argv[1] + sizeof PREFIX - 1, '/') || chdir(argv[1])) return 6;
	if (show("file") || show("alias") || show("link") || show("subdir")) return 7;
	if (chflags("alias", 0) || lchflags("link", 0) || chflags("subdir", 0)) return 8;
	puts("cleared");
	if (show("file") || show("alias") || show("link") || show("subdir")) return 9;
	if (unlink("link") || unlink("alias") || unlink("file") || rmdir("subdir")) return 10;
	return chdir("/") || rmdir(argv[1]);
}
