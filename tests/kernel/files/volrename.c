// setattrlist of a volume's name (ATTR_VOL_INFO | ATTR_VOL_NAME), by root, of the volume a file is
// on (the root, or argv[1], by a descriptor as the volume may move): a name the buffer has no room after, an empty name and one with no
// ATTR_VOL_INFO; a new name, which the volume's name and its root's then are, and which those
// watching the file systems hear of as VQ_UPDATE; and the old name back. Diskarbitrationd renames
// a volume so for Finder.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <unistd.h>

struct named {
	uint32_t length;
	attrreference_t ref;
	char name[256];
} __attribute__((packed));

static int rename_to(int fd, const char *name, attrgroup_t volattr, size_t room) {
	struct attrlist list = {ATTR_BIT_MAP_COUNT, 0, 0, volattr, 0, 0, 0};
	struct {
		attrreference_t ref;
		char name[256];
	} __attribute__((packed)) buf = {{sizeof(attrreference_t), (uint32_t)strlen(name) + 1}, {0}};
	memcpy(buf.name, name, strlen(name) + 1);
	return fsetattrlist(fd, &list, &buf, sizeof buf.ref + strlen(name) + 1 + room, 0) ? errno : 0;
}

static void names(int fd, char *volume) {
	struct named got = {0}, root = {0};
	struct attrlist vol = {ATTR_BIT_MAP_COUNT, 0, 0, ATTR_VOL_INFO | ATTR_VOL_NAME, 0, 0, 0};
	struct attrlist cmn = {ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_NAME, 0, 0, 0, 0};
	struct statfs fs;
	if (fgetattrlist(fd, &vol, &got, sizeof got, 0) || fstatfs(fd, &fs) || getattrlist(fs.f_mntonname, &cmn, &root, sizeof root, 0)) {
		strcpy(volume, "?");
		return;
	}
	strlcpy(volume, (char *)&got.ref + got.ref.attr_dataoffset, 256);
	printf("  the root is named as the volume: %d\n", strcmp(volume, (char *)&root.ref + root.ref.attr_dataoffset) == 0 || strcmp(fs.f_mntonname, "/") != 0);
}

int main(int argc, char **argv) {
	int path = open(argc > 1 ? argv[1] : "/", O_RDONLY);
	char was[256], now[256];
	if (path < 0) return 1;
	names(path, was);
	int kq = kqueue();
	struct kevent ev;
	EV_SET(&ev, 0, EVFILT_FS, EV_ADD | EV_CLEAR, 0, 0, 0);
	kevent(kq, &ev, 1, NULL, 0, NULL);
	printf("no room after the name: %d\n", rename_to(path, "Renamed HD", ATTR_VOL_INFO | ATTR_VOL_NAME, 0));
	printf("an empty name: %d\n", rename_to(path, "", ATTR_VOL_INFO | ATTR_VOL_NAME, 1));
	printf("no ATTR_VOL_INFO: %d\n", rename_to(path, "Renamed HD", ATTR_VOL_NAME, 1));
	names(path, now);
	printf("  name unchanged: %d\n", strcmp(was, now) == 0);
	printf("a new name: %d\n", rename_to(path, "Renamed HD", ATTR_VOL_INFO | ATTR_VOL_NAME, 1));
	names(path, now);
	printf("  named %s\n", now);
	struct timespec wait = {2, 0};
	struct kevent out;
	int got = kevent(kq, NULL, 0, &out, 1, &wait);
	printf("  heard: %d fflags %#x data %ld\n", got, got > 0 ? out.fflags : 0, got > 0 ? (long)out.data : 0);
	printf("the old name back: %d\n", rename_to(path, was, ATTR_VOL_INFO | ATTR_VOL_NAME, 1));
	names(path, now);
	printf("  name as it was: %d\n", strcmp(was, now) == 0);
	return 0;
}
