// A file's access list set and read as attributes (setattrlist and getattrlist,
// ATTR_CMN_EXTENDED_SECURITY), as a program that saves a file in place of another does to give
// the new one the old one's.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <unistd.h>

// A security record as the kernel has it (bsd/sys/kauth.h, which gives programs no name for it).
struct ace {
	unsigned char who[16];
	uint32_t flags, rights;
};
struct filesec {
	uint32_t magic;
	unsigned char owner[16], group[16];
	uint32_t entries, flags;
	struct ace ace[];
};
enum { MAGIC = 0x012cc16d, NO_LIST = 0xffffffff, DENY = 2, DELETE = 1 << 4, MOST = 128 };

static char path[1024];

// The list a file has, to getattrlist: how long what it gives is, and how many entries.
static void show(const char *when) {
	struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_EXTENDED_SECURITY};
	struct {
		uint32_t length;
		attrreference_t ref;
		char data[1024];
	} __attribute__((packed)) got;
	memset(&got, 0, sizeof got);
	int r = getattrlist(path, &list, &got, sizeof got, 0);
	if (r != 0) {
		printf("%s: getattrlist: %s\n", when, strerror(errno));
		return;
	}
	if (got.ref.attr_length == 0) {
		printf("%s: no security record\n", when);
		return;
	}
	struct filesec *sec = (struct filesec *)((char *)&got.ref + got.ref.attr_dataoffset);
	printf("%s: a record of %u bytes, its mark right %d, entries %d", when, got.ref.attr_length, sec->magic == MAGIC, (int)sec->entries);
	if (sec->entries != NO_LIST && sec->entries > 0) {
		printf(", the first of flags %#x and rights %#x", sec->ace[0].flags, sec->ace[0].rights);
	}
	printf("\n");
}

// Sets the list: of so many entries, or of none (-1), said to be so long.
static void set(const char *what, int entries, uint32_t magic, int longer, uint32_t also) {
	struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_EXTENDED_SECURITY | also};
	struct {
		uint32_t mode;
		attrreference_t ref;
		char data[4096];
	} __attribute__((packed)) with;
	memset(&with, 0, sizeof with);
	with.mode = 0640;
	char *values = also ? (char *)&with : (char *)&with.ref;
	struct filesec *sec = (struct filesec *)with.data;
	sec->magic = magic;
	sec->entries = entries < 0 ? NO_LIST : (uint32_t)entries;
	// Everyone, whom the system knows by a name of its own, may not delete it.
	static const unsigned char everyone[16] = {0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0x00, 0x00, 0x00, 0x0c};
	for (int i = 0; i < entries; i++) {
		memcpy(sec->ace[i].who, everyone, 16);
		sec->ace[i].flags = DENY;
		sec->ace[i].rights = DELETE << (i % 8);
	}
	with.ref.attr_dataoffset = sizeof with.ref;
	with.ref.attr_length = (uint32_t)(sizeof(struct filesec) + (entries < 0 ? 0 : entries) * sizeof(struct ace)) + longer;
	size_t size = (size_t)(with.data - values) + with.ref.attr_length;
	int r = setattrlist(path, &list, values, size, 0);
	printf("%s: %s\n", what, r == 0 ? "set" : strerror(errno));
}

int main(void) {
	const char *tmp = getenv("TMPDIR");
	snprintf(path, sizeof path, "%s/listsec.%d", tmp ? tmp : "/tmp", (int)getpid());
	int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
	if (fd < 0) {
		perror("open");
		return 1;
	}
	close(fd);
	show("a new file");
	set("a list of one entry", 1, MAGIC, 0, 0);
	show("after");
	set("a list of two with a mode", 2, MAGIC, 0, ATTR_CMN_ACCESSMASK);
	show("after");
	set("a record that starts as none does", 1, 0x12345678, 0, 0);
	set("a record said to be longer than it is", 1, MAGIC, 8, 0);
	set("more entries than a list may have", MOST + 1, MAGIC, 0, 0);
	show("after those");
	set("a record that has no list", -1, MAGIC, 0, 0);
	show("after");
	set("a list of no entries", 0, MAGIC, 0, 0);
	show("after");
	unlink(path);
	return 0;
}
