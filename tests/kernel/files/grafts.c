// What a program without the entitlement for it is told of the images grafted into a file's
// volume (FSIOC_GET_GRAFT_INFO, which lsd asks with the entitlement): refused on a volume,
// and as any request is of a device, of /dev and of nothing.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

int fsctl(const char *, unsigned long, void *, unsigned int);
int ffsctl(int, unsigned long, void *, unsigned int);

typedef struct { uint64_t file, dir, base, len, flags; } record;
typedef struct { uint16_t count, index; uint8_t in, pad[3]; void *buffer; } asked;
#define GET_GRAFT_INFO _IOWR('J', 102, asked)

static void said(const char *what, int r, asked *g, uint16_t count) {
	if (r) printf("%s: %s", what, strerror(errno));
	else printf("%s: answered, %u grafts, in one: %u, the %uth", what, g->count, g->in, g->index);
	printf("%s\n", r && (g->count != count || g->index != 0x7777 || g->in != 0x55) ? ", and what was asked is changed" : "");
}

static void ask(const char *name, const char *path, uint16_t count, int buffer, unsigned options) {
	record records[8];
	char what[256];
	asked g = {.count = count, .index = 0x7777, .in = 0x55, .buffer = buffer ? records : NULL};
	snprintf(what, sizeof what, "%s, room for %u, %s, options %u", name, count, buffer ? "a buffer" : "no buffer", options);
	errno = 0;
	said(what, fsctl(path, GET_GRAFT_INFO, &g, options), &g, count);
}

int main(void) {
	const char *paths[] = {"/", "/System/Library/CoreServices", "/System/Cryptexes", "/System/Cryptexes/OS", "/System/Volumes/Preboot", "/System/Volumes/Data", "/usr/bin/true", "/private/var", "/dev", "/dev/null", "/nonexistent"};
	for (unsigned i = 0; i < sizeof paths / sizeof *paths; i++) {
		ask(paths[i], paths[i], 0, 0, 0);
		ask(paths[i], paths[i], 8, 1, 0);
	}
	ask("the home", getenv("HOME"), 0, 0, 0);
	ask("the home", getenv("HOME"), 8, 1, 0);
	ask("/", "/", 0, 0, 1);
	char mine[1024];
	snprintf(mine, sizeof mine, "%s/grafts.%d", getenv("HOME"), getpid());
	int fd = open(mine, O_CREAT | O_RDWR, 0600);
	if (fd < 0) { perror("open"); return 1; }
	ask("a file of its own", mine, 8, 1, 0);
	asked g = {.count = 0, .index = 0x7777, .in = 0x55};
	errno = 0;
	said("a file of its own, open", ffsctl(fd, GET_GRAFT_INFO, &g, 0), &g, 0);
	close(fd);
	unlink(mine);
	return 0;
}
