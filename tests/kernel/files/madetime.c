// When a file was made, set by setattrlist (ATTR_CMN_CRTIME): stat and getattrlist say what was
// set, a time after the file was written too, and when it was written and read stay; written
// before it was made, it was made then too; and a rename keeps it. It prints the same natively
// on a Mac as under ipswrun.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/attr.h>
#include <sys/stat.h>
int main(void) {
	char file[600];
	snprintf(file, sizeof file, "%s/born.%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	close(open(file, O_CREAT | O_WRONLY, 0600));
	struct stat was, now;
	stat(file, &was);
	struct attrlist al = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_CRTIME};
	struct timespec made = {1000000000, 123000};
	int r = setattrlist(file, &al, &made, sizeof made, 0);
	stat(file, &now);
	printf("a file's making set to a time long past: %d; stat says it %d; written when it was %d, read when it was %d\n", r, now.st_birthtimespec.tv_sec == made.tv_sec && now.st_birthtimespec.tv_nsec == made.tv_nsec,
	       now.st_mtimespec.tv_sec == was.st_mtimespec.tv_sec && now.st_mtimespec.tv_nsec == was.st_mtimespec.tv_nsec, now.st_atimespec.tv_sec == was.st_atimespec.tv_sec);
	struct { uint32_t len; struct timespec made; } __attribute__((packed)) got = {0};
	getattrlist(file, &al, &got, sizeof got, 0);
	printf("getattrlist says it: %d\n", got.made.tv_sec == made.tv_sec && got.made.tv_nsec == made.tv_nsec);
	struct timespec later = {now.st_mtimespec.tv_sec + 86400, 0};
	r = setattrlist(file, &al, &later, sizeof later, 0);
	stat(file, &now);
	printf("set to a day after it was written: %d; stat says it %d; written when it was %d\n", r, now.st_birthtimespec.tv_sec == later.tv_sec, now.st_mtimespec.tv_sec == was.st_mtimespec.tv_sec);
	struct timespec both[2] = {{1100000000, 0}, {1200000000, 0}};
	struct attrlist two = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_CRTIME | ATTR_CMN_MODTIME};
	r = setattrlist(file, &two, both, sizeof both, 0);
	stat(file, &now);
	printf("its making and its writing set together: %d; made %d, written %d\n", r, now.st_birthtimespec.tv_sec == 1100000000, now.st_mtimespec.tv_sec == 1200000000);
	struct timespec t[2] = {{900000000, 0}, {900000000, 0}};
	utimensat(AT_FDCWD, file, t, 0);
	stat(file, &now);
	printf("written, by utimensat, before it was made: made then too %d (made %ld)\n", now.st_birthtimespec.tv_sec == 900000000, (long)now.st_birthtimespec.tv_sec);
	char to[640]; snprintf(to, sizeof to, "%s~", file);
	rename(file, to); stat(to, &now);
	printf("renamed, it keeps when it was made: %d\n", now.st_birthtimespec.tv_sec == 900000000);
	unlink(to);
	return 0;
}
