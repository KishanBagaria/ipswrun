// Edges of the calls that name files: a link made through a symbolic link that leads nowhere or
// round, a link with a flag there is none of, a rename that takes a file out of sight of its
// other names (RENAME_SECLUDE), a folder cloned with what is in it and a clone onto a name that
// is taken, an extended attribute replaced that is not there or read into too little room, and
// fsync of what is no file. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/clonefile.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

static const char *said(long r) {
	static char text[8][48];
	static int next;
	char *t = text[next++ & 7];
	if (r < 0)
		snprintf(t, 48, "%s", strerror(errno));
	else
		snprintf(t, 48, "%ld", r);
	return t;
}

static int links(const char *path) {
	struct stat st;
	return lstat(path, &st) == 0 ? (int)st.st_nlink : -1;
}

static void make(const char *path, const char *text) {
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	write(fd, text, strlen(text));
	close(fd);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/pathedges.%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	if (mkdir(dir, 0700) != 0 || chdir(dir) != 0) {
		perror(dir);
		return 1;
	}

	// Links through symbolic links.
	make("file", "one\n");
	symlink("nowhere", "dangling");
	symlink("round", "round");
	symlink("file", "tofile");
	printf("link through one that leads nowhere: %s\n", said(link("dangling", "l1")));
	printf("link through one that leads round: %s\n", said(link("round", "l2")));
	printf("link through one that leads to a file: %s, the file has %d names\n", said(link("tofile", "l3")), links("file"));
	printf("linkat with a flag there is none of: %s\n", said(linkat(AT_FDCWD, "file", AT_FDCWD, "l4", 0x100)));
	printf("linkat of the link itself: %s, the link has %d names\n", said(linkat(AT_FDCWD, "tofile", AT_FDCWD, "l5", 0)), links("tofile"));
	printf("linkat following it: %s, the file has %d names\n", said(linkat(AT_FDCWD, "tofile", AT_FDCWD, "l6", AT_SYMLINK_FOLLOW)), links("file"));
	printf("link of a folder: %s\n", said(link(".", "l7")));
	printf("link onto a name that is taken: %s\n", said(link("file", "l3")));

	// A rename that secludes.
	make("two", "two\n");
	link("two", "two.other");
	printf("secluded, of a file with %d names: %s", links("two"), said(renameatx_np(AT_FDCWD, "two", AT_FDCWD, "two.away", RENAME_SECLUDE)));
	printf(", then it has %d and its other name %d\n", links("two.away"), links("two.other"));
	make("three", "three\n");
	printf("secluded and swapped: %s\n", said(renameatx_np(AT_FDCWD, "three", AT_FDCWD, "file", RENAME_SECLUDE | RENAME_SWAP)));
	mkdir("folder", 0755);
	printf("a folder secluded: %s\n", said(renameatx_np(AT_FDCWD, "folder", AT_FDCWD, "folder.away", RENAME_SECLUDE)));
	printf("swapped with a name that is not there: %s\n", said(renameatx_np(AT_FDCWD, "three", AT_FDCWD, "none", RENAME_SWAP)));
	printf("not onto a name that is taken: %s\n", said(renameatx_np(AT_FDCWD, "three", AT_FDCWD, "file", RENAME_EXCL)));
	printf("swapped and not onto a taken name: %s\n", said(renameatx_np(AT_FDCWD, "three", AT_FDCWD, "file", RENAME_SWAP | RENAME_EXCL)));
	printf("a flag there is none of: %s\n", said(renameatx_np(AT_FDCWD, "three", AT_FDCWD, "four", 0x8000)));

	// Clones.
	mkdir("tree", 0755);
	mkdir("tree/sub", 0755);
	make("tree/sub/leaf", "leaf\n");
	printf("a folder cloned: %s", said(clonefile("tree", "tree.clone", 0)));
	char text[16] = "";
	int fd = open("tree.clone/sub/leaf", O_RDONLY);
	long n = read(fd, text, sizeof text - 1);
	close(fd);
	printf(", a file in it reads %ld bytes: %s", n, n > 0 ? text : "\n");
	printf("cloned onto a name that is taken: %s\n", said(clonefile("file", "three", 0)));
	printf("cloned into itself: %s\n", said(clonefile("tree", "tree/sub/again", 0)));
	printf("a clone of what is not there: %s\n", said(clonefile("none", "none.clone", 0)));
	printf("a link cloned: %s, a link still %d\n", said(clonefile("tofile", "link.clone", CLONE_NOFOLLOW)),
		(int)(readlink("link.clone", text, sizeof text) > 0));
	printf("a clone with a flag there is none of: %s\n", said(clonefile("file", "flag.clone", 0x8000)));

	// Extended attributes.
	printf("replace an attribute that is not there: %s\n", said(setxattr("file", "user.none", "v", 1, 0, XATTR_REPLACE)));
	printf("make one: %s\n", said(setxattr("file", "user.one", "value", 5, 0, XATTR_CREATE)));
	printf("make it again: %s\n", said(setxattr("file", "user.one", "value", 5, 0, XATTR_CREATE)));
	printf("both make and replace: %s\n", said(setxattr("file", "user.two", "v", 1, 0, XATTR_CREATE | XATTR_REPLACE)));
	char value[16];
	printf("its size: %s\n", said(getxattr("file", "user.one", NULL, 0, 0, 0)));
	printf("read into two bytes: %s\n", said(getxattr("file", "user.one", value, 2, 0, 0)));
	printf("read from a place in it: %s\n", said(getxattr("file", "user.one", value, sizeof value, 2, 0)));
	printf("one that is not there: %s\n", said(getxattr("file", "user.none", value, sizeof value, 0, 0)));
	printf("a name of 128 bytes: %s\n", said(setxattr("file",
		"user.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "v", 1, 0, 0)));
	printf("taken away: %s, and again: %s\n", said(removexattr("file", "user.one", 0)), said(removexattr("file", "user.one", 0)));

	// fsync of what is no file.
	char name[32];
	snprintf(name, sizeof name, "/pe.%d", getpid());
	int shm = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
	printf("fsync of shared memory: %s\n", said(fsync(shm)));
	shm_unlink(name);
	close(shm);
	int p[2];
	pipe(p);
	printf("fsync of a pipe: %s\n", said(fsync(p[1])));
	printf("fsync of a folder: %s\n", said(fsync(fd = open(".", O_RDONLY))));
	close(fd);
	printf("fsync of a descriptor that is closed: %s\n", said(fsync(99)));

	chdir("/");
	char cmd[1100];
	snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
	system(cmd);
	return 0;
}
