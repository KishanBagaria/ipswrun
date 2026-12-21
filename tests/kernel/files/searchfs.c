// searchfs copies out both the updated cursor and an unsigned long match
// count on filesystem errors. The private cursor and catalog order vary.
// A search by file number, as mds makes of each volume it indexes, matches
// every object of the volume whatever the bounds; of the guest's own files it
// prints which were found, and whether a match packs as getattrlist does.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static struct fssearchblock block;
static struct attrlist attrs = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_NAME};
static struct searchstate state;
static unsigned char data[1024];
static char previous[1024];
static struct {
	uint32_t length;
	attrreference_t ref;
	char text[8];
} param = {sizeof param, {8, 7}, "sYstEm"};

static void probe(const char *label, const char *path, unsigned options, int resume) {
	if (!resume) {
		memset(&state, 0, sizeof state);
		state.ss_union_layer = 9;
	}
	uint64_t count = UINT64_MAX;
	memset(data, 0, sizeof data);
	int rc = syscall(225, path, &block, &count, 0, options, &state);
	int error = rc < 0 ? errno : 0;
	printf("%s: %d %d count %lld layer %u", label, rc, error, (long long)count, state.ss_union_layer);
	if (count == 1) {
		uint32_t size;
		attrreference_t ref;
		memcpy(&size, data, 4);
		memcpy(&ref, data + 4, sizeof ref);
		const char *name = (const char *)data + 12;
		int valid = ref.attr_dataoffset == 8 && ref.attr_length > 1 &&
		            ref.attr_length <= sizeof data - 12 && size == ((12 + ref.attr_length + 3) & ~3u) &&
		            strnlen(name, ref.attr_length) == ref.attr_length - 1;
		printf(" name %d", valid);
		if (resume) printf(" next %d", valid && strcmp(previous, name) != 0);
		if (block.searchattrs.commonattr) printf(" match %d", valid && !strcasecmp(param.text, name));
		if (valid) strcpy(previous, name);
	}
	puts("");
}

static const char *own[] = {"plain", "folder", "folder/inner", ".dotfile", "invisible", "invisible/child",
                            "System", "System/a", "System/a/b", "last"};
#define OWN (sizeof own / sizeof *own)
static uint64_t ids[OWN];
static char dir[1024];
static unsigned char big[1 << 20];

static struct {
	uint32_t length;
	uint64_t id;
} __attribute__((packed)) low = {12, 0}, high = {12, UINT64_MAX};

// byid: a search by file number to the end, with these options and return attributes. It
// prints how it ended and which of the guest's files it found.
static void byid(const char *label, unsigned options, struct attrlist *ret) {
	struct fssearchblock b = {.returnattrs = ret, .returnbuffer = big, .returnbuffersize = sizeof big, .maxmatches = 4096,
	                          .timelimit = {5, 0}, .searchparams1 = &low, .sizeofsearchparams1 = sizeof low,
	                          .searchparams2 = &high, .sizeofsearchparams2 = sizeof high,
	                          .searchattrs = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_FILEID}};
	struct searchstate s = {0};
	int found[OWN] = {0}, rc, error, calls = 0;
	unsigned long count, total = 0;
	do {
		count = 999;
		rc = searchfs(dir, &b, &count, 0x08000103, options | (calls ? 0 : SRCHFS_START), &s);
		error = rc < 0 ? errno : 0;
		if (rc < 0 && error != EAGAIN) break;
		unsigned char *p = big;
		for (unsigned long i = 0; i < count; i++) {
			uint32_t length;
			uint64_t id;
			memcpy(&length, p, 4);
			memcpy(&id, p + 4, 8); // the file number comes first of what is asked here
			for (unsigned j = 0; j < OWN; j++) found[j] |= ids[j] == id;
			p += length;
		}
		total += count;
	} while (error == EAGAIN && ++calls < 10000);
	printf("%s: %d %d count %s:", label, rc, error, total ? "some" : (count ? "?" : "0"));
	for (unsigned j = 0; j < OWN; j++)
		if (found[j]) printf(" %s", own[j]);
	puts("");
}

// alike: the guest's file plain as a search by its number packs it, against getattrlist.
static void alike(const char *label, struct attrlist *ret) {
	struct {
		uint32_t length;
		uint64_t id;
	} __attribute__((packed)) only = {12, ids[0]};
	struct attrlist criteria = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_FILEID};
	struct fssearchblock b = {.returnattrs = ret, .returnbuffer = big, .returnbuffersize = sizeof big, .maxmatches = 4096,
	                          .timelimit = {5, 0}, .searchparams1 = &only, .sizeofsearchparams1 = sizeof only,
	                          .searchparams2 = &only, .sizeofsearchparams2 = sizeof only, .searchattrs = criteria};
	struct searchstate s = {0};
	char path[1100];
	unsigned char got[1024];
	snprintf(path, sizeof path, "%s/plain", dir);
	if (getattrlist(path, ret, got, sizeof got, FSOPT_NOFOLLOW)) return;
	uint32_t want;
	memcpy(&want, got, 4);
	int rc, error, same = 0, calls = 0;
	unsigned long count;
	do {
		count = 0;
		rc = searchfs(dir, &b, &count, 0, SRCHFS_MATCHFILES | (calls ? 0 : SRCHFS_START), &s);
		error = rc < 0 ? errno : 0;
		unsigned char *p = big;
		for (unsigned long i = 0; i < count; i++) {
			uint32_t length;
			memcpy(&length, p, 4);
			same |= length == want && !memcmp(p, got, want);
			p += length;
		}
	} while (error == EAGAIN && !same && ++calls < 10000);
	printf("%s: same %d\n", label, same);
}

static void byids(void) {
	snprintf(dir, sizeof dir, "%s/searchfs-%d", getenv("HOME"), getpid());
	mkdir(dir, 0755);
	for (unsigned j = 0; j < OWN; j++) {
		char path[1100];
		snprintf(path, sizeof path, "%s/%s", dir, own[j]);
		if (!strcmp(own[j], "folder") || !strcmp(own[j], "invisible") || !strcmp(own[j], "System") || !strcmp(own[j], "System/a"))
			mkdir(path, 0755);
		else
			close(open(path, O_CREAT | O_WRONLY, 0644));
		if (!strcmp(own[j], "invisible")) {
			char info[32] = {0};
			info[8] = 0x40; // kIsInvisible
			setxattr(path, XATTR_FINDERINFO_NAME, info, sizeof info, 0, 0);
		}
		struct stat st;
		lstat(path, &st);
		ids[j] = st.st_ino;
	}
	struct attrlist id = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_FILEID};
	unsigned both = SRCHFS_MATCHFILES | SRCHFS_MATCHDIRS;
	byid("by id", both, &id);
	byid("by id, files", SRCHFS_MATCHFILES, &id);
	byid("by id, folders", SRCHFS_MATCHDIRS, &id);
	byid("by id, neither", 0, &id);
	byid("by id, negated", both | SRCHFS_NEGATEPARAMS, &id);
	byid("by id, partial names", both | SRCHFS_MATCHPARTIALNAMES, &id);
	byid("by id, not invisible", both | SRCHFS_SKIPINVISIBLE, &id);
	byid("by id, not System", both | SRCHFS_SKIPINAPPROPRIATE, &id);
	struct attrlist volume = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_FILEID, .volattr = ATTR_VOL_NAME};
	byid("by id, volume attributes", both, &volume);
	// mds's own list: the group, the user's access and the returned attributes are not given.
	struct attrlist mds = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = 0x8225c60b, .dirattr = 6, .fileattr = 0x1202};
	byid("by id, mds's attributes", 0x6c, &mds);
	byid("by id, mds's attributes, negated", both | SRCHFS_NEGATEPARAMS, &mds);
	struct attrlist bad[] = {{.bitmapcount = 5, .commonattr = ATTR_CMN_FILEID | ATTR_CMN_GRPID},
	                         {.bitmapcount = 5, .commonattr = ATTR_CMN_FILEID | ATTR_CMN_RETURNED_ATTRS},
	                         {.bitmapcount = 5, .commonattr = ATTR_CMN_FILEID, .dirattr = ATTR_DIR_ALLOCSIZE},
	                         {.bitmapcount = 5, .commonattr = ATTR_CMN_FILEID, .fileattr = ATTR_FILE_FORKCOUNT},
	                         {.bitmapcount = 5, .commonattr = ATTR_CMN_FILEID, .forkattr = 1}};
	for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++) {
		char label[64];
		snprintf(label, sizeof label, "by id, unreturnable %u", i);
		byid(label, both, &bad[i]);
		snprintf(label, sizeof label, "by id, unreturnable %u, negated", i);
		byid(label, both | SRCHFS_NEGATEPARAMS, &bad[i]);
		snprintf(label, sizeof label, "by id, unreturnable %u, neither", i);
		byid(label, 0, &bad[i]);
	}
	low.length = 0;
	byid("by id, empty first block", both, &id);
	low.length = 12, high.length = 0;
	byid("by id, empty second block", both, &id);
	high.length = 4096;
	byid("by id, long second block", both, &id);
	high.length = 12;
	struct attrlist common = {.bitmapcount = 5, .commonattr = 0x0604ffef};
	alike("common attributes", &common);
	struct attrlist file = {.bitmapcount = 5, .commonattr = ATTR_CMN_FILEID | ATTR_CMN_NAME, .fileattr = 0x363f};
	alike("file attributes", &file);
}

int main(void) {
	unsigned start = SRCHFS_START | SRCHFS_MATCHFILES | SRCHFS_MATCHDIRS;
	probe("null attrs", "/", start, 0);
	block.returnattrs = &attrs;
	probe("zero", "/", start, 0);
	probe("continue zero", "/", 0, 0);
	probe("missing", "/no-such-ipswrun-searchfs-path", start, 0);
	block.sizeofsearchparams2 = 4097;
	probe("large", "/", start, 0);
	block.sizeofsearchparams2 = 1;
	probe("bad params", "/", start, 0);
	block.sizeofsearchparams2 = 0;
	block.maxmatches = 1;
	probe("devfs", "/dev", start, 0);
	probe("empty", "/", start, 0);
	block.returnbuffer = data;
	block.returnbuffersize = 4;
	probe("small", "/", start, 0);
	attrs.commonattr = 0;
	probe("exact fit", "/", start, 0);
	attrs.commonattr = ATTR_CMN_NAME;
	block.returnbuffersize = sizeof data;
	probe("unknown option", "/", start | 0x40000000, 0);
	block.maxmatches = 1UL << 32;
	probe("zero low word", "/", start, 0);
	block.maxmatches++;
	probe("one low word", "/", start, 0);
	block.maxmatches = 1;
	probe("first", "/", start, 0);
	probe("resume", "/", start & ~SRCHFS_START, 1);
	block.searchattrs = attrs;
	block.searchparams1 = block.searchparams2 = &param;
	block.sizeofsearchparams1 = block.sizeofsearchparams2 = sizeof param;
	block.sizeofsearchparams1 = 11;
	probe("short first name", "/", start, 0);
	block.sizeofsearchparams1 = sizeof param;
	param.ref.attr_dataoffset = -1;
	probe("negative", "/", start, 0);
	param.ref.attr_dataoffset = 12;
	probe("outside", "/", start, 0);
	param.ref.attr_dataoffset = 8;
	block.sizeofsearchparams2 = 12;
	probe("short second name", "/", start, 0);
	block.sizeofsearchparams2 = sizeof param;
	probe("name", "/", start, 0);
	byids();
	return 0;
}
