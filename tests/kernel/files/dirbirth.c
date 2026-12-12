// geod supplies a 52-byte buffer with only ATTR_CMN_CRTIME selected.
// XNU copies the buffer before unpacking the selected fields.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static char dir[1024];
static struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_CRTIME};
static struct timespec dates[1024] = {{1000000000, 123000}, {1100000000, 456000}};

static void probe(const char *label, const void *data, size_t size) {
	struct stat before, after;
	if (stat(dir, &before)) exit(1);
	int rc = setattrlist(dir, &list, (void *)data, size, FSOPT_NOFOLLOW);
	int err = rc < 0 ? errno : 0;
	if (stat(dir, &after)) exit(1);
	struct attrlist birth = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_CRTIME};
	struct __attribute__((packed)) {
		uint32_t length;
		struct timespec date;
	} got = {0};
	if (getattrlist(dir, &birth, &got, sizeof got, FSOPT_NOFOLLOW)) exit(1);
	struct timespec expected = rc == 0 ? dates[0] : before.st_birthtimespec;
	printf("%s: %d %d stat %d attr %d\n", label, rc, err,
	       after.st_birthtimespec.tv_sec == expected.tv_sec && after.st_birthtimespec.tv_nsec == expected.tv_nsec,
	       got.date.tv_sec == expected.tv_sec && got.date.tv_nsec == expected.tv_nsec);
}

int main(void) {
	snprintf(dir, sizeof dir, "%s/dirbirth.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir)) return 1;
	probe("padded", dates, 52);
	dates[0].tv_sec++;
	probe("empty", dates, 0);
	probe("short", dates, sizeof dates[0] - 1);
	probe("null", NULL, 52);
	list.commonattr |= ATTR_CMN_MODTIME;
	probe("short second field", dates, sizeof dates[0]);
	list.commonattr = ATTR_CMN_CRTIME;
	size_t page = getpagesize();
	char *mem = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	if (mem == MAP_FAILED || mprotect(mem + page, page, PROT_NONE)) return 1;
	char *end = mem + page - 128;
	memcpy(end, dates, 128);
	probe("unreadable padding", end, 129);
	munmap(mem, 2 * page);
	probe("8192", dates, 8192);
	dates[0].tv_sec++;
	probe("8193", dates, 8193);
	probe("too large", dates, sizeof dates);
	return rmdir(dir) != 0;
}
