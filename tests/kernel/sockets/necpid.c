// Network.framework asks NECP for a signed identifier of the calling
// executable. Check its UUID and tag stability without printing either.
#include <errno.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int necp_open(int);
int necp_client_action(int, uint32_t, void *, size_t, void *, size_t);

struct record {
	uint8_t uuid[16];
	uint32_t length;
	uint8_t tag[32];
};

static int query(int fd, unsigned action, void *type, size_t width, void *out, size_t size) {
	int r = necp_client_action(fd, action, type, width, out, size);
	return r < 0 ? -errno : r;
}

int main(void) {
	int a = necp_open(0), b = necp_open(0);
	if (a < 0 || b < 0) return 1;
	uint32_t type = 1, other = 2;
	struct record records[2] = {0};
	size_t n = sizeof records[0];
	printf("null %d %d width %d %d short %d\n",
	    query(a, 24, NULL, 4, records, n), query(a, 24, &type, 4, NULL, n),
	    query(a, 24, &type, 3, records, n), query(a, 24, &type, 5, records, n),
	    query(a, 24, &type, 4, records, n-1));
	printf("type %d input %d output %d",
	    query(a, 24, &other, 4, records, n), query(a, 24, (void *)1, 4, records, n),
	    query(a, 24, &type, 4, (void *)1, n));
	printf(" untouched %d\n", !memcmp(records, &records[1], n));
	const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(0);
	const struct load_command *cmd = (const struct load_command *)(mh+1);
	const uint8_t *uuid = NULL;
	for (uint32_t i = 0; i < mh->ncmds; i++) {
		if (cmd->cmd == LC_UUID) uuid = ((const struct uuid_command *)cmd)->uuid;
		cmd = (const struct load_command *)((const uint8_t *)cmd + cmd->cmdsize);
	}
	if (!uuid) return 2;
	int got = query(a, 24, &type, 4, records, sizeof records);
	printf("get %d executable %d length %u nonzero %d tail %d\n", got,
	    !memcmp(records[0].uuid, uuid, 16), records[0].length,
	    memcmp(records[0].tag, (uint8_t[32]){0}, 32) != 0,
	    !memcmp(&records[1], &(struct record){0}, n));
	int again = query(b, 24, &type, 4, &records[1], n);
	printf("again %d same %d\n", again, !memcmp(records, &records[1], n));
	printf("set null %d self %d\n", query(a, 25, NULL, 0, NULL, 0),
	    query(a, 25, &type, 4, records, n));
	close(a);
	close(b);
	return 0;
}
