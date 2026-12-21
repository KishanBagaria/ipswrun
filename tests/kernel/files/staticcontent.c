// F_SETSTATICCONTENT (fcntl 68): that what is written to a file will mostly stay as it is. It
// takes write access to the file by its mode now, not the descriptor's; the system volume and
// what is no file are refused, and /dev/null has no such control.
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
static void t(const char *what, int fd, long v) { errno = 0; int r = fcntl(fd, 68, v); printf("%-28s arg %ld: r=%d errno=%d\n", what, v, r, r < 0 ? errno : 0); }
int main(void) {
	char p[] = "/tmp/staticcontentXXXXXX"; int fd = mkstemp(p);
	t("file rw", fd, 1); t("file rw", fd, 0); t("file rw", fd, 5);
	int ro = open(p, O_RDONLY); t("file ro", ro, 1);
	int wo = open(p, O_WRONLY); t("file wo", wo, 1);
	int d = open("/tmp/", O_RDONLY); t("dir", d, 1);
	int pf[2]; pipe(pf); t("pipe", pf[1], 1);
	int n = open("/dev/null", O_RDWR); t("/dev/null", n, 1);
	int s = open("/System/Library/CoreServices/SystemVersion.plist", O_RDONLY); t("system file ro", s, 1);
	t("bad fd", 999, 1);
	chmod(p, 0444); int ro2 = open(p, O_RDONLY); t("0444 file ro", ro2, 1); t("rw fd after chmod 0444", fd, 1);
	unlink(p);
}
