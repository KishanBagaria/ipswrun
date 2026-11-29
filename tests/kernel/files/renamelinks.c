// renamex_np and renameatx_np told that no name on the way may be a link (RENAME_NOFOLLOW_ANY):
// under a link to a folder, of a link itself, by whole paths with and without one of the system's
// links (/tmp), with the other ways of saying how, and from a folder's descriptor. It prints the
// same natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static const char *e(int r) { return r ? strerror(errno) : "0"; }
static void file(const char *p) { int f = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600); if (f >= 0) close(f); }
static const char *is(const char *p) { struct stat s; if (lstat(p, &s)) return "not there"; return S_ISLNK(s.st_mode) ? "a link" : S_ISDIR(s.st_mode) ? "a folder" : "a file"; }
int main(void) {
	setvbuf(stdout, 0, _IONBF, 0);
	char base[PATH_MAX], real[PATH_MAX]; const char *t = getenv("TMPDIR");
	snprintf(base, sizeof base, "%s/rn.XXXXXX", t && *t ? t : "/tmp"); if (!mkdtemp(base)) { perror("mkdtemp"); return 1; }
	realpath(base, real); chdir(real);
	mkdir("d", 0700); mkdir("d/e", 0700); symlink("d", "ld"); symlink("d/e", "le"); file("a"); file("d/b"); symlink("a", "la");
	printf("with no link on the way: %s; then a is %s and c %s\n", e(renamex_np("a", "c", 0x10)), is("a"), is("c"));
	printf("from under a link to a folder: %s; d/b is %s\n", e(renamex_np("ld/b", "x", 0x10)), is("d/b"));
	printf("to under a link to a folder: %s; c is %s\n", e(renamex_np("c", "ld/x", 0x10)), is("c"));
	printf("a link itself, the last name: %s; la is %s and lb %s\n", e(renamex_np("la", "lb", 0x10)), is("la"), is("lb"));
	printf("onto a link, the last name: %s; lb is %s, c %s\n", e(renamex_np("c", "lb", 0x10)), is("lb"), is("c"));
	file("a");
	printf("a folder under a folder: %s; d/e is %s, d/f %s\n", e(renamex_np("d/e", "d/f", 0x10)), is("d/e"), is("d/f"));
	char abs1[PATH_MAX], abs2[PATH_MAX];
	snprintf(abs1, sizeof abs1, "%s/a", real); snprintf(abs2, sizeof abs2, "%s/g", real);
	printf("by whole paths with no link: %s; g is %s\n", e(renamex_np(abs1, abs2, 0x10)), is("g"));
	{ char sys[] = "/tmp/renamelinks.XXXXXX"; if (mkdtemp(sys)) { snprintf(abs1, sizeof abs1, "%s/s", sys); snprintf(abs2, sizeof abs2, "%s/t", sys); file(abs1);
	  printf("by whole paths through a link of the system's (/tmp): %s; the file is %s\n", e(renamex_np(abs1, abs2, 0x10)), is(abs1)); unlink(abs1); rmdir(sys); } }
	printf("with the name that is to be new only (0x14), free: %s; taken: ", e(renamex_np("g", "h", 0x14))); file("g"); printf("%s\n", e(renamex_np("g", "h", 0x14)));
	printf("each for the other (0x12): %s; under a link: %s\n", e(renamex_np("g", "h", 0x12)), e(renamex_np("g", "ld/b", 0x12)));
	int dir = open("d", O_RDONLY), ldir = open("ld", O_RDONLY);
	printf("from a folder's descriptor: %s; from one opened by a link: %s; a name with a link under it: %s\n", e(renameatx_np(dir, "b", dir, "b2", 0x10)), e(renameatx_np(ldir, "b2", ldir, "b3", 0x10)), e(renameatx_np(dir, "../ld/b3", dir, "b4", 0x10)));
	printf("a name that is not there: %s; with .. in it and no link: %s\n", e(renamex_np("nothing", "x", 0x10)), e(renamex_np("d/../h", "d/../i", 0x10)));
	printf("at the end: %s %s %s %s\n", is("h"), is("i"), is("d/b3"), is("d/b4"));
	return 0;
}
