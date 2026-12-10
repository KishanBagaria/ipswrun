// What a path that begins /.nofollow/ or /.resolve/<flags>/ is to stat, lstat, open, access and
// readlink: the path after the prefix, refused as the flags say (xnu's RESOLVE_* of sys/paths.h).
// Left out, as the emulator does not have them: flags beyond the kernel source's (128 is taken
// by macOS 27.2.1), and /.nofollow and /.resolve as names of the root directory themselves.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdlib.h>
static const char *e(int r) { return r < 0 ? strerror(errno) : "ok"; }
static void t(const char *what, const char *path) {
	struct stat st; char buf[1100];
	int s = stat(path, &st); const char *se = e(s);
	int l = lstat(path, &st); const char *le = e(l);
	int fd = open(path, O_RDONLY); const char *oe = e(fd); if (fd >= 0) close(fd);
	int a = access(path, F_OK); const char *ae = e(a);
	ssize_t r = readlink(path, buf, sizeof buf); const char *re = e((int)r);
	printf("%-44s stat %s | lstat %s | open %s | access %s | readlink %s\n", what, se, le, oe, ae, re);
}
int main(void) {
	char dir[] = "/private/tmp/rp.XXXXXX"; if (!mkdtemp(dir)) return 1;
	char p[1200], q[1200];
	snprintf(p, sizeof p, "%s/file", dir); close(open(p, O_CREAT | O_WRONLY, 0644));
	snprintf(q, sizeof q, "%s/hard", dir); link(p, q);
	snprintf(p, sizeof p, "%s/one", dir); close(open(p, O_CREAT | O_WRONLY, 0644));
	snprintf(q, sizeof q, "%s/link", dir); symlink("one", q);
	snprintf(q, sizeof q, "%s/sub", dir); mkdir(q, 0755);
	snprintf(q, sizeof q, "%s/dirlink", dir); symlink("sub", q);
	snprintf(q, sizeof q, "%s/sub/in", dir); close(open(q, O_CREAT | O_WRONLY, 0644));
	const char *d = dir; /* /private/tmp/rp.X: no link on the way */
#define T(what, fmt, ...) do { snprintf(p, sizeof p, fmt, ##__VA_ARGS__); t(what, p); } while (0)
	T("resolve/0 a file", "/.resolve/0%s/one", d);
	T("resolve/33 a file", "/.resolve/33%s/one", d);
	T("resolve/127 a file", "/.resolve/127%s/one", d);
	T("resolve/01 (leading zero)", "/.resolve/01%s/one", d);
	T("resolve/x (no number)", "/.resolve/x%s/one", d);
	T("resolve/1 with no more", "/.resolve/1");
	T("resolve/1/ the root", "/.resolve/1/");
	T("resolve/1 nothing there", "/.resolve/1%s/none", d);
	T("resolve/1 last is a link", "/.resolve/1%s/link", d);
	T("resolve/1 a link on the way", "/.resolve/1%s/dirlink/in", d);
	T("resolve/1 through /tmp", "/.resolve/1/tmp/%s/one", d + 13);
	T("nofollow a file", "/.nofollow%s/one", d);
	T("nofollow last is a link", "/.nofollow%s/link", d);
	T("nofollow a link on the way", "/.nofollow%s/dirlink/in", d);
	T("resolve/2 a step up", "/.resolve/2%s/sub/../one", d);
	T("resolve/2 no step up", "/.resolve/2%s/sub/in", d);
	T("resolve/2 a dot", "/.resolve/2%s/./one", d);
	T("resolve/8 /dev/null", "/.resolve/8/dev/null");
	T("resolve/8 /dev", "/.resolve/8/dev");
	T("resolve/8 a file", "/.resolve/8%s/one", d);
	T("resolve/32 two links", "/.resolve/32%s/file", d);
	T("resolve/32 one link", "/.resolve/32%s/one", d);
	T("resolve/32 a directory", "/.resolve/32%s/sub", d);
	T("resolve/32 link to one-link file", "/.resolve/32%s/link", d);
	T("resolve/4 a file", "/.resolve/4%s/one", d);
	T("resolve/16 a file", "/.resolve/16%s/one", d);
	T("resolve/64 a file", "/.resolve/64%s/one", d);
	T("resolve twice", "/.resolve/1/.resolve/1%s/one", d);
	T("not at the start", "%s/.resolve/1/one", d);
	/* What a link leads to is kept as it is written, and is looked for as it says when followed. */
	snprintf(q, sizeof q, "%s/prefixed", dir);
	snprintf(p, sizeof p, "/.nofollow%s/one", d);
	printf("a link to a path with a prefix: %s", e(symlink(p, q)));
	char text[1200]; ssize_t n = readlink(q, text, sizeof text - 1);
	printf(", reads back %s", n > 0 && (text[n] = 0, strncmp(text, "/.nofollow/", 11) == 0) ? "with it" : "without it");
	struct stat st; printf(", stat through it %s\n", e(stat(q, &st)));
	snprintf(q, sizeof q, "%s/prefixedlink", dir);
	snprintf(p, sizeof p, "/.nofollow%s/dirlink/in", d);
	symlink(p, q); printf("a link to a path with a prefix and a link in it: stat through it %s\n", e(stat(q, &st)));
	chdir("/");
	T("relative .resolve", ".resolve/1%s/one", d);
	T("relative .nofollow", ".nofollow%s/one", d);
	T("//.resolve", "//.resolve/1%s/one", d);
	snprintf(p, sizeof p, "rm -rf %s", dir); system(p);
	return 0;
}
