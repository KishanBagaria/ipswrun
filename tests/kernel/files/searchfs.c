// searchfs copies out both the updated cursor and an unsigned long match
// count on filesystem errors. The private cursor and catalog order vary.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/attr.h>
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
	return 0;
}
