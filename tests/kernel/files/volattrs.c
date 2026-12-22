// What a volume says of its attributes (ATTR_VOL_ATTRIBUTES): which are valid and which are native,
// the extended common ones (ATTR_CMNEXT_*) among them, which CoreServices asks files for only where
// / says they are valid. Then what comes of it: a URL's device, by which Finder tells a folder of
// the read-only system volume from one of the data volume, and a file's clone id.
#include <CoreFoundation/CoreFoundation.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

extern const CFStringRef _kCFURLDeviceRefNumKey;

static void attributes(const char *path) {
	struct attrlist want = {.bitmapcount = ATTR_BIT_MAP_COUNT, .volattr = ATTR_VOL_INFO | ATTR_VOL_ATTRIBUTES};
	struct {
		uint32_t length;
		attribute_set_t valid, native;
	} __attribute__((packed)) got = {0};
	int r = getattrlist(path, &want, &got, sizeof got, 0);
	printf("%s: %d errno %d length %u\n", path, r, r ? errno : 0, got.length);
	attribute_set_t sets[] = {got.valid, got.native};
	for (int i = 0; i < 2; i++)
		printf("  %s: common %#x volume %#x directory %#x file %#x extended %#x\n", i ? "native" : "valid",
		    sets[i].commonattr, sets[i].volattr, sets[i].dirattr, sets[i].fileattr, sets[i].forkattr);
}

static void device(const char *path, uint32_t system, uint32_t data) {
	CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, strlen(path), true);
	CFNumberRef number = NULL;
	int64_t n = 0;
	if (CFURLCopyResourcePropertyForKey(url, _kCFURLDeviceRefNumKey, &number, NULL) && number)
		CFNumberGetValue(number, kCFNumberSInt64Type, &n);
	uint32_t dev = (uint32_t)n;
	printf("%s: a URL's device is the %s volume's\n", path, dev == system ? "system" : dev == data ? "data" : "other");
}

static void clone(const char *path) {
	struct stat st;
	struct attrlist want = {.bitmapcount = ATTR_BIT_MAP_COUNT, .forkattr = ATTR_CMNEXT_CLONEID};
	struct {
		uint32_t length;
		uint64_t id;
	} __attribute__((packed)) got = {0};
	int r = getattrlist(path, &want, &got, sizeof got, FSOPT_ATTR_CMN_EXTENDED | FSOPT_NOFOLLOW);
	lstat(path, &st);
	printf("%s: clone id %d errno %d: %s\n", path, r, r ? errno : 0, got.id == st.st_ino ? "its number" : got.id == 2 ? "2" : "another");
}

int main(void) {
	const char *volumes[] = {"/", "/usr", "/System/Volumes/Data", "/Users", "/System/Volumes/Preboot", "/dev"};
	for (int i = 0; i < 6; i++) attributes(volumes[i]);
	struct statfs system, data;
	if (statfs("/", &system) || statfs("/System/Volumes/Data", &data)) return 1;
	const char *folders[] = {"/", "/usr", "/System/Library", "/System/Volumes/Data", "/Users", "/Library", "/private/var"};
	for (int i = 0; i < 7; i++) device(folders[i], system.f_fsid.val[0], data.f_fsid.val[0]);
	int fd = open("/tmp/volattrs.new", O_CREAT | O_RDWR | O_TRUNC, 0644);
	write(fd, "new", 3);
	close(fd);
	clone("/tmp/volattrs.new");
	unlink("/tmp/volattrs.new");
	const char *files[] = {"/", "/usr/bin/true", "/System/Volumes/Data", "/Users", "/Library", "/etc"};
	for (int i = 0; i < 6; i++) clone(files[i]);
	return 0;
}
