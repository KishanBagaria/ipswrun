// APFS snapshot queries. Avoid printing a host volume's identifiers.
#include <TargetConditionals.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int fsctl(const char *, unsigned long, void *, unsigned);
int ffsctl(int, unsigned long, void *, unsigned);
#define SNAPINFO 0xc1204a43
#define PACKAGE_EXTS 0x80104102

struct query {
	uint64_t selector;
	uint8_t uuid[16];
	uint64_t xid;
	char name[256];
};

static int ask(const char *path, void *q) {
	return fsctl(path, SNAPINFO, q, 0) < 0 ? errno : 0;
}

int main(void) {
	int fd = open("/", O_RDONLY);
	if (fd < 0) return 1;
	struct query q = {0};
	printf("bad pointers %d %d %d %d\n", ask("/", NULL), ask("/", (void *)1),
	    ask("/dev", NULL), ask("/dev/null", NULL));
	printf("dev %d null %d\n", ask("/dev", &q), ask("/dev/null", &q));
	const char *names[] = {"", ".", "..", "/", "a/b", "/dev/disk1"};
	for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
		q.selector = 3;
		strcpy(q.name, names[i]);
		struct query before = q;
		int path = ask("/", &q);
		int desc = ffsctl(fd, SNAPINFO, &q, 0) < 0 ? errno : 0;
		printf("name '%s' path %d fd %d unchanged %d\n", names[i], path, desc, !memcmp(&q, &before, sizeof q));
	}
	uint64_t selectors[] = {1, 2, 4, 1ULL << 32, UINT64_MAX};
	for (unsigned i = 0; i < sizeof selectors / sizeof *selectors; i++) {
		q = (struct query){.selector = selectors[i]};
		printf("selector %llu err %d\n", q.selector, ask("/", &q));
	}
#if TARGET_OS_OSX
	memset(&q, 0x61, sizeof q);
	q.selector = 0;
	struct query expected = q;
	expected.xid = 0;
	int rc = ask("/System/Volumes/Data", &q);
	printf("data %d only xid cleared %d\n", rc, !memcmp(&q, &expected, sizeof q));
#endif
	uint64_t empty[2] = {0};
	int outer = fsctl("/", PACKAGE_EXTS, NULL, 0) < 0 ? errno : 0;
	int denied = fsctl("/", PACKAGE_EXTS, empty, 0) < 0 ? errno : 0;
	printf("extensions null %d empty %d\n", outer, denied);
	close(fd);
	return 0;
}
