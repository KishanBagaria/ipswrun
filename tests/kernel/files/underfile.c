// A name under what is no directory: a file of the home, a link to one, a device, a file of the
// system. Every call says it is no directory (ENOTDIR), whatever it was to do. It prints the same
// natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static const char *said(long r) {
	static char text[64][64];
	static int next;
	char *t = text[next++ % 64];
	snprintf(t, 64, "%s", r < 0 ? strerror(errno) : "0");
	return t;
}
static void all(const char *what, const char *path) {
	struct stat st;
	char buf[64];
	printf("%s: stat %s; lstat %s; open %s; to make %s; access %s; unlink %s; rmdir %s; mkdir %s; rename from %s; rename to %s; link from %s; symlink at %s; readlink %s; chdir %s; truncate %s; chmod %s\n", what,
	       said(stat(path, &st)), said(lstat(path, &st)), said(open(path, O_RDONLY)), said(open(path, O_CREAT | O_WRONLY, 0644)), said(access(path, F_OK)), said(unlink(path)), said(rmdir(path)), said(mkdir(path, 0755)),
	       said(rename(path, "nd.other")), said(rename("nd.file", path)), said(link(path, "nd.other")), said(symlink("x", path)), said(readlink(path, buf, sizeof buf)), said(chdir(path)), said(truncate(path, 0)),
	       said(chmod(path, 0644)));
}
int main(void) {
	setvbuf(stdout, 0, _IONBF, 0);
	if (chdir(getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp"))
		return 1;
	close(open("nd.file", O_CREAT | O_WRONLY, 0644));
	symlink("nd.file", "nd.link");
	all("under a file", "nd.file/x");
	all("under a link to a file", "nd.link/x");
	all("under a device", "/dev/null/x");
	all("under a file of the system", "/bin/ls/x");
	all("under a file, two down", "nd.file/x/y");
	all("a file with a slash after", "nd.file/");
	all("a link to a file with a slash after", "nd.link/");
	all("a device with a slash after", "/dev/null/");
	all("a file of the system with a slash after", "/bin/ls/");
	all("under nothing", "nd.nothing/x");
	unlink("nd.file"), unlink("nd.link");
	return 0;
}
