// access(2) and whom a process really is: access asks as the user and group the process
// really is, not the ones it acts as, which is what faccessat with AT_EACCESS asks as, and
// open. Run as root, which sets itself apart: acting as a user, and really a user while
// acting as root. It prints the same on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *names[] = {"root's, mode 600", "the user's, mode 600", "root's, mode 644", "root's, mode 755", "root's, mode 700", "a directory of root's, mode 700", "a file in it"};
static const char *files[] = {"r600", "u600", "r644", "r755", "r700", "d700", "d700/in"};

static const char *said(int r) {
	static char text[8][40];
	static int next;
	char *t = text[next++ % 8];
	snprintf(t, 40, "%s", r < 0 ? strerror(errno) : "yes");
	return t;
}

static void asked(const char *who) {
	printf("%s (really %d, acting as %d):\n", who, getuid() == 0 ? 0 : 1, geteuid() == 0 ? 0 : 1);
	for (int i = 0; i < 7; i++) {
		int h = open(files[i], O_RDONLY);
		const char *opened = said(h);
		if (h >= 0)
			close(h);
		printf("  %s: access to read: %s, to write: %s, to run: %s; as whom it acts, to read: %s, to write: %s, to run: %s; opened to read: %s\n", names[i], said(access(files[i], R_OK)), said(access(files[i], W_OK)),
		       said(access(files[i], X_OK)), said(faccessat(AT_FDCWD, files[i], R_OK, AT_EACCESS)), said(faccessat(AT_FDCWD, files[i], W_OK, AT_EACCESS)), said(faccessat(AT_FDCWD, files[i], X_OK, AT_EACCESS)), opened);
	}
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	if (geteuid()) {
		printf("not root: nothing to set apart\n");
		return 0;
	}
	const char *tmp = getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp";
	char dir[1024];
	snprintf(dir, sizeof dir, "%s%saccessids.XXXXXX", tmp, tmp[strlen(tmp) - 1] == '/' ? "" : "/");
	if (!mkdtemp(dir) || chmod(dir, 0755) || chdir(dir))
		return 1;
	static const int modes[] = {0600, 0600, 0644, 0755, 0700};
	for (int i = 0; i < 5; i++) {
		close(open(files[i], O_CREAT | O_WRONLY, 0600));
		chmod(files[i], modes[i]);
	}
	chown("u600", 501, 20);
	mkdir("d700", 0700);
	close(open("d700/in", O_CREAT | O_WRONLY, 0644));
	asked("root");
	seteuid(501);
	asked("root acting as a user");
	seteuid(0);
	setreuid(501, 0);
	asked("a user acting as root");
	setreuid(0, 0);
	setregid(20, 0);
	asked("root, of the user's group and acting as root's");
	setregid(0, 0);
	for (int i = 6; i >= 0; i--)
		i == 5 ? rmdir(files[i]) : unlink(files[i]);
	chdir("/");
	rmdir(dir);
	return 0;
}
