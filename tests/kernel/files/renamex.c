// renamex_np: a rename that says how. Only if nothing has the new name (RENAME_EXCL), or each
// of two files for the other (RENAME_SWAP); what the other flags answer where nothing is in
// their way. It says what each call answers and what the two names then hold. It prints the
// same natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void make(const char *name, const char *content) {
	int h = open(name, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	write(h, content, strlen(content));
	close(h);
}

static const char *holds(const char *name) {
	static char text[4][32];
	static int next;
	char *t = text[next++ % 4];
	struct stat st;
	if (lstat(name, &st))
		return "nothing";
	if (S_ISDIR(st.st_mode))
		return "a directory";
	if (S_ISLNK(st.st_mode)) {
		char to[16] = "";
		readlink(name, to, sizeof to - 1);
		snprintf(t, 32, "a link to %s", to);
		return t;
	}
	int h = open(name, O_RDONLY);
	ssize_t n = read(h, t, 31);
	t[n > 0 ? n : 0] = 0;
	close(h);
	return t;
}

static void renamed(const char *what, const char *from, const char *to, unsigned flags) {
	errno = 0;
	int r = renamex_np(from, to, flags);
	printf("%s: %s; a holds %s, b holds %s\n", what, r ? strerror(errno) : "done", holds("a"), holds("b"));
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	const char *tmp = getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp";
	char dir[1024];
	snprintf(dir, sizeof dir, "%s%srenamex.XXXXXX", tmp, tmp[strlen(tmp) - 1] == '/' ? "" : "/");
	if (!mkdtemp(dir) || chdir(dir))
		return 1;
	make("a", "A"), make("b", "B");
	renamed("only if nothing is there, onto a file", "a", "b", RENAME_EXCL);
	unlink("b");
	renamed("onto nothing", "a", "b", RENAME_EXCL);
	make("a", "A2");
	renamed("each for the other", "a", "b", RENAME_SWAP);
	unlink("b");
	renamed("each for the other, the second not there", "a", "b", RENAME_SWAP);
	renamed("the first not there", "b", "a", RENAME_SWAP);
	make("b", "B");
	renamed("both ways of saying how at once", "a", "b", RENAME_SWAP | RENAME_EXCL);
	renamed("the flag 8", "a", "b", 8);
	renamed("the flag 0x100", "a", "b", 0x100);
	renamed("a file for itself", "a", "a", RENAME_SWAP);
	renamed("a file onto itself, only if nothing is there", "a", "a", RENAME_EXCL);
	renamed("with no flag", "a", "b", 0);
	make("a", "A3");
	unlink("b"), mkdir("b", 0755);
	renamed("a file for a directory", "a", "b", RENAME_SWAP);
	renamed("only if nothing is there, a file onto a directory", "b", "a", RENAME_EXCL);
	rmdir("a"), unlink("b");
	make("a", "A"), make("b", "B");
	symlink("a", "l");
	renamed("a link for a file", "l", "b", RENAME_SWAP);
	printf("  and the link's name holds %s\n", holds("l"));
	unlink("a"), unlink("b"), unlink("l");
	chdir("/");
	rmdir(dir);
	return 0;
}
