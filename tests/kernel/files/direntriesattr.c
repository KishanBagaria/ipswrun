// The legacy getdirentriesattr call reaches VNOP_READDIRATTR after the
// input copies, descriptor checks and directory authorization.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static struct attrlist names = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_NAME};
static struct attrlist kinds = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_NAME | ATTR_CMN_OBJTYPE};

static void probe(const char *label, int fd, struct attrlist *want, int inputs, int outputs) {
	unsigned int count = 3, state = 55;
	off_t base = 77, position = lseek(fd, 0, SEEK_CUR);
	char buffer[1024] = {0}, empty[1024] = {0};
	int r = syscall(222, fd, want, outputs ? buffer : NULL, sizeof buffer,
	                inputs ? &count : NULL, outputs ? &base : NULL, outputs ? &state : NULL, 0);
	int error = r < 0 ? errno : 0;
	printf("%s: %d %d unchanged %d\n", label, r, error,
	       count == 3 && state == 55 && base == 77 && !memcmp(buffer, empty, sizeof buffer) &&
	       lseek(fd, 0, SEEK_CUR) == position);
}

int main(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/dirattr.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(path)) return 1;
	int d = open(path, O_RDONLY), ends[2], queue = kqueue();
	int file = openat(d, "file", O_CREAT | O_RDWR, 0600), writefd = openat(d, "file", O_WRONLY);
	int systemdir = open("/System/Library/CoreServices", O_RDONLY), dev = open("/dev", O_RDONLY);
	if (d < 0 || file < 0 || writefd < 0 || queue < 0 || pipe(ends) || systemdir < 0 || dev < 0) return 1;
	probe("bad list", -1, NULL, 1, 1);
	probe("bad count", -1, &names, 0, 1);
	probe("bad fd", -1, &names, 1, 1);
	probe("pipe", ends[0], &names, 1, 1);
	probe("queue", queue, &names, 1, 1);
	probe("file", file, &names, 1, 1);
	probe("write only", writefd, &names, 1, 1);
	probe("system", systemdir, &names, 1, 1);
	probe("dev", dev, &names, 1, 1);
	probe("directory", d, &names, 1, 1);
	probe("null outputs", d, &names, 1, 0);
	struct attrlist bad = {.bitmapcount = 4};
	probe("bad bitmap", d, &bad, 1, 1);
	if (fchmod(d, 0400)) return 1;
	probe("read names", d, &names, 1, 1);
	probe("read kinds", d, &kinds, 1, 1);
	if (fchmod(d, 0100)) return 1;
	probe("search only", d, &names, 1, 1);
	if (fchmod(d, 0700) || unlinkat(d, "file", 0) || rmdir(path)) return 1;
	return 0;
}
