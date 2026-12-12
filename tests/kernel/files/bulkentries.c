// Attribute records in a directory readable without search permission, and
// buffer boundaries for the APFS and generic directory enumeration paths.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <unistd.h>

static unsigned char buffer[4096];
static struct attrlist names = {.bitmapcount = 5, .commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME};

static int readattrs(int fd, struct attrlist *attributes, size_t size) {
	memset(buffer, 0, sizeof buffer);
	int n = getattrlistbulk(fd, attributes, buffer, size, 0);
	return n < 0 ? -errno : n;
}

static void sizes(int d, struct attrlist attributes) {
	for (size_t size = 0; size <= 40; size += size == 0 ? 35 : 1) {
		lseek(d, 0, SEEK_SET);
		int n = readattrs(d, &attributes, size);
		unsigned length = 0;
		memcpy(&length, buffer, sizeof length);
		int rest = readattrs(d, &attributes, sizeof buffer);
		printf("%zu: %d length %u remaining %d\n", size, n, length, rest);
	}
}

static void ids(int d, ino_t file, ino_t dir) {
	lseek(d, 0, SEEK_SET);
	struct attrlist a = names;
	a.commonattr |= ATTR_CMN_OBJTYPE | ATTR_CMN_FILEID;
	int n = readattrs(d, &a, sizeof buffer), correct = 0;
	size_t offset = 0;
	for (int i = 0; i < n && offset + 48 <= sizeof buffer; i++) {
		unsigned length, type, mask;
		attrreference_t ref;
		ino_t ino;
		unsigned char *p = buffer + offset;
		memcpy(&length, p, 4);
		memcpy(&mask, p + 4, 4);
		memcpy(&ref, p + 24, 8);
		memcpy(&type, p + 32, 4);
		memcpy(&ino, p + 36, 8);
		if (length != 48 || mask != a.commonattr || ref.attr_dataoffset != 20) break;
		if ((type == 1 && ino == file && !memcmp(p + 44, "a", 2)) ||
		    (type == 2 && ino == dir && !memcmp(p + 44, "dir", 4))) correct++;
		offset += length;
	}
	printf("ids: %d correct %d\n", n, correct);
}

int main(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/bulk.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(path)) return 1;
	int d = open(path, O_RDONLY), ends[2];
	int file = openat(d, "a", O_CREAT | O_RDWR, 0600), wo = openat(d, "a", O_WRONLY);
	struct stat st, child;
	if (d < 0 || file < 0 || wo < 0 || pipe(ends) || mkdirat(d, "dir", 0700) ||
	    fstat(file, &st) || fstatat(d, "dir", &child, 0)) return 1;
	printf("null list: file %d write %d pipe %d directory %d\n",
	       readattrs(file, NULL, 0), readattrs(wo, NULL, 0), readattrs(ends[0], NULL, 0), readattrs(d, NULL, 0));
	sizes(d, names);
	struct attrlist kinds = names;
	kinds.commonattr |= ATTR_CMN_OBJTYPE;
	sizes(d, kinds);
	kinds.bitmapcount = 4;
	lseek(d, 0, SEEK_SET);
	printf("short bitmap: %d\n", readattrs(d, &kinds, sizeof buffer));
	ids(d, st.st_ino, child.st_ino);
	if (fchmod(d, 0400)) return 1;
	ids(d, st.st_ino, child.st_ino);
	if (fchmod(d, 0700) || unlinkat(d, "a", 0) || unlinkat(d, "dir", AT_REMOVEDIR) || rmdir(path)) return 1;
	return 0;
}
