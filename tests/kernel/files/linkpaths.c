// Paths that go through symbolic links out of the folder they are in, to the system's own
// files and back, and paths with ".." after a link: what access, chdir, stat, lstat, readlink,
// open and starting a program say of each. A ".." after a link is the folder above what the link
// leads to, not the one the link is in. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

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

static const char *kind(const char *path, int follow) {
	struct stat st;
	if ((follow ? stat : lstat)(path, &st))
		return said(-1);
	return S_ISDIR(st.st_mode) ? "a directory" : S_ISLNK(st.st_mode) ? "a link" : S_ISREG(st.st_mode) ? "a file" : "something else";
}

static const char *linked(const char *path) {
	static char text[4][PATH_MAX];
	static int next;
	char *t = text[next++ % 4];
	ssize_t n = readlink(path, t, PATH_MAX - 1);
	if (n < 0)
		return said(-1);
	t[n] = 0;
	return t;
}

static const char *run(const char *path) {
	pid_t pid;
	char *argv[] = {(char *)path, NULL};
	int r = posix_spawn(&pid, path, NULL, NULL, argv, environ), status;
	if (r) {
		errno = r;
		return said(-1);
	}
	waitpid(pid, &status, 0);
	return WIFEXITED(status) ? said(WEXITSTATUS(status)) : "ended by a signal";
}

static void all(const char *what, const char *path) {
	int fd = open(path, O_RDONLY);
	printf("%s: access to read %s, to run %s; stat: %s; lstat: %s; open: %s\n", what, said(access(path, R_OK)), said(access(path, X_OK)), kind(path, 1), kind(path, 0),
	       fd < 0 ? said(-1) : "opened");
	if (fd >= 0)
		close(fd);
}

static const char *into(const char *path) {
	static char text[4][PATH_MAX + 64];
	static int next;
	char *t = text[next++ % 4], cwd[PATH_MAX], back[PATH_MAX];
	getcwd(back, sizeof back);
	if (chdir(path))
		return said(-1);
	snprintf(t, PATH_MAX + 64, "0, to %s", getcwd(cwd, sizeof cwd) ? (strncmp(cwd, back, strlen(back)) ? cwd : "under where it was") : "nowhere it can say");
	chdir(back);
	return t;
}

int main(void) {
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/linkpaths.%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	if (mkdir(dir, 0700) || chdir(dir))
		return 1;
	mkdir("a", 0755), mkdir("a/b", 0755), mkdir("c", 0755);
	close(open("a/in-a", O_CREAT | O_WRONLY, 0644)), close(open("a/b/in-b", O_CREAT | O_WRONLY, 0644)), close(open("c/in-c", O_CREAT | O_WRONLY, 0644));
	symlink("/usr/bin", "to-usr-bin"), symlink("/usr/bin/true", "to-true"), symlink("/bin", "to-bin"), symlink("/etc", "to-etc"), symlink("/private/etc/hosts", "to-hosts");
	symlink("/System/Library/CoreServices/SystemVersion.plist", "to-version"), symlink("/", "to-root"), symlink("/nowhere/at/all", "to-nowhere"), symlink("/usr/lib", "to-usr-lib");
	symlink("/var", "to-var"), symlink("/tmp", "to-tmp"), symlink("/dev/null", "to-null"), symlink("/dev", "to-dev");
	symlink("a/b", "to-b"), symlink("../c", "a/to-c"), symlink("to-b", "to-to-b"), symlink("/usr/bin/..", "to-usr");

	// Out to the system's own files.
	all("a link to /usr/bin", "to-usr-bin");
	all("a file through it", "to-usr-bin/true");
	all("a link to /usr/bin/true", "to-true");
	all("a link to /bin", "to-bin");
	all("a link to /etc, itself a link", "to-etc");
	all("a file through it", "to-etc/hosts");
	all("a link to /private/etc/hosts", "to-hosts");
	all("a link to the system's version", "to-version");
	all("a link to the root", "to-root");
	all("the system through it", "to-root/System/Library/CoreServices/SystemVersion.plist");
	all("a link to /usr/lib", "to-usr-lib");
	all("a link to /var", "to-var");
	all("a link to /tmp", "to-tmp");
	all("a link to /dev/null", "to-null");
	all("a link to /dev", "to-dev");
	all("a device through it", "to-dev/null");
	all("a link to nowhere", "to-nowhere");
	all("a link to /usr/bin/..", "to-usr");
	all("a file through it", "to-usr/bin/true");
	printf("chdir through: to /usr/bin: %s; to /bin: %s; to /etc: %s; to the root: %s; to /usr/lib: %s; to /var: %s; to /tmp: %s; to /dev: %s; to nowhere: %s; to /usr/bin/..: %s\n",
	       into("to-usr-bin"), into("to-bin"), into("to-etc"), into("to-root"), into("to-usr-lib"), into("to-var"), into("to-tmp"), into("to-dev"), into("to-nowhere"), into("to-usr"));
	printf("starting a program through: a link to it: %s; a link to its folder: %s; a link to /bin: %s; a link to the root: %s; a link to nowhere: %s\n", run("to-true"),
	       run("to-usr-bin/true"), run("to-bin/test"), run("to-root/usr/bin/true"), run("to-nowhere"));

	// ".." after a link.
	printf("readlink: of a link: %s; one in a folder: %s; one reached through \"..\": %s; through a link and \"..\": %s; through two: %s\n", linked("to-b"), linked("a/to-c"),
	       linked("a/b/../to-c"), linked("to-b/../to-c"), linked("to-to-b/../to-c"));
	printf("lstat: through \"..\": %s; through a link and \"..\": of a file %s, of a link %s, of what is beside the link %s; through a link out and \"..\": %s, %s\n", kind("a/b/../in-a", 0),
	       kind("to-b/../in-a", 0), kind("to-b/../to-c", 0), kind("to-b/../c", 0), kind("to-usr-bin/../lib", 0), kind("to-usr-bin/../bin/true", 0));
	printf("stat: through a link and \"..\": of a file %s, of what is beside the link %s; through a link in a folder and \"..\": %s, %s; through a link out and \"..\": %s\n",
	       kind("to-b/../in-a", 1), kind("to-b/../c", 1), kind("a/to-c/../a/in-a", 1), kind("a/to-c/../in-a", 1), kind("to-usr-bin/../lib", 1));
	printf("access: through a link and \"..\": %s, of what is beside the link %s; open: %s, %s; through a link out and \"..\": %s\n", said(access("to-b/../in-a", F_OK)),
	       said(access("to-b/../c", F_OK)), said(open("to-b/../in-a", O_RDONLY) < 0 ? -1 : 0), said(open("to-b/../c/in-c", O_RDONLY) < 0 ? -1 : 0), said(access("to-usr-bin/../bin/true", X_OK)));
	printf("chdir through a link and \"..\": %s; through a link out and \"..\": %s; making a file through a link and \"..\": %s", into("to-b/.."), into("to-usr-bin/.."),
	       said(open("to-b/../made", O_CREAT | O_WRONLY | O_EXCL, 0644) < 0 ? -1 : 0));
	printf(", where it is then: in the folder the link leads into %s, beside the link %s\n", kind("a/made", 0), kind("made", 0));
	// ".." after one of the system's own links: /etc, /tmp and /var lead into /private.
	printf("lstat above /etc: of var %s, of tmp %s, of usr %s, of private %s; stat: of var %s, of usr %s; readlink: of var \"%s\", of usr \"%s\"; access of usr: %s; chdir: %s\n", kind("/etc/../var", 0),
	       kind("/tmp/../tmp", 0), kind("/etc/../usr", 0), kind("/var/../private", 0), kind("/etc/../var", 1), kind("/etc/../usr", 1), linked("/etc/../var"), linked("/etc/../usr"),
	       said(access("/etc/../usr", F_OK)), into("/etc/.."));
	printf("above a link to /etc: lstat of var %s, of usr %s; open of usr: %s; above /var/db: %s; above /usr/lib: %s\n", kind("to-etc/../var", 0), kind("to-etc/../usr", 0),
	       said(open("to-etc/../usr", O_RDONLY) < 0 ? -1 : 0), kind("/var/db/../tmp", 0), kind("/usr/lib/../bin", 0));
	printf("making: a file through a link out: %s; a folder: %s; a link: %s; removing a file through one: %s, by its own name: %s, a folder through one: %s; renaming one out through one: %s\n",
	       said(open("to-usr-bin/made", O_CREAT | O_WRONLY, 0644)), said(mkdir("to-usr-bin/made", 0755)), said(symlink("x", "to-usr-bin/made")), said(unlink("to-usr-bin/true")),
	       said(unlink("/usr/bin/true")), said(rmdir("to-usr/bin")), said(rename("a/in-a", "to-usr-bin/in-a")));
	printf("removing a link out leaves what it leads to: %s, then: the link %s, the file %s\n", said(unlink("to-true")), kind("to-true", 0), kind("/usr/bin/true", 0));
	return 0;
}
