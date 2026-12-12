// __mac_getfsstat takes an array of pointers to struct mac, one per
// legacy statfs slot. Check when the first record reaches user memory.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static unsigned char buf[336]; // LP64 user64_statfs
static char text[64];
static struct label { size_t len; char *str; } label = {sizeof text, text};
static struct label *labels[2] = {&label, NULL};

static void probe(const char *name, void *out, int size, void *mac, int bytes, const char *key) {
	memset(buf, 0xa5, sizeof buf);
	strcpy(text, key);
	errno = 0;
	int n = syscall(426, out, size, mac, bytes, MNT_NOWAIT);
	printf("%s: %d errno %d record %d label [%s]\n", name, n, errno, buf[0] != 0xa5, text);
}

int main(void) {
	int n = sizeof buf;
	int count = syscall(18, NULL, 0, MNT_NOWAIT);
	printf("count matches %d\n", count > 0 && syscall(426, NULL, n, labels, 8, MNT_NOWAIT) == count);
	probe("plain", buf, n, NULL, 0, "*");
	probe("negative", buf, -1, NULL, 0, "*");
	probe("negative mac", buf, n, NULL, -1, "*");
	probe("no array", buf, n, NULL, 16, "*");
	probe("zero slots", buf, n-1, labels, 0, "*");
	probe("no full pointer", buf, n-1, labels, 7, "*");
	probe("short record", buf, n-1, labels, 8, "*");
	probe("short array", buf, n, labels, 7, "*");
	probe("long array", buf, n, labels, 16, "*");
	probe("bad array", NULL, n, (void *)1, 8, "*");
	probe("bad record", (void *)1, n, labels, 8, "*");
	probe("wildcard", buf, n, labels, 8, "*");
	probe("trailing byte", buf, n+1, labels, 9, "?missing");
	probe("unknown", buf, n, labels, 8, "missing");
	probe("empty", buf, n, labels, 8, "");
	label.len = 0;
	probe("zero length", buf, n, labels, 8, "*");
	probe("null label", buf, n, labels+1, 8, "*");
	return 0;
}
