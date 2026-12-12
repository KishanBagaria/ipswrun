// Compare APFS directory totals through both older requests and DIR_STATS_OP.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int fsctl(const char *, unsigned long, void *, unsigned int);
int ffsctl(int, unsigned long, void *, unsigned int);

#define GET_SIZE 0x40184a03
#define GET_SIZE_EXT 0xc0284a20
#define DIR_STATS 0xc1104a71

static int ask(const char *path, unsigned long cmd, void *data) {
	return fsctl(path, cmd, data, 0) < 0 ? errno : 0;
}

static void totals(const char *path, unsigned version) {
	uint64_t size[3] = {0}, ext[5] = {2, 123}, req[34], expected[34] = {version};
	memset(req, 0xaa, sizeof req);
	req[0] = version;
	req[1] = 0;
	int err = ask(path, GET_SIZE, size);
	int fd = open(path, O_RDONLY);
	int extended = ffsctl(fd, GET_SIZE_EXT, ext, 0) < 0 ? errno : 0;
	close(fd);
	int stats = ask(path, DIR_STATS, req);
	expected[6] = size[2];
	expected[7] = size[0];
	expected[8] = size[1];
	printf("%s totals %d %llu/%llu/%llu extended %d match %d stats v%u %d match %d\n",
	       path, err, size[0], size[1], size[2], extended,
	       ext[0] == 2 && ext[1] == 123 && !memcmp(ext + 2, size, sizeof size),
	       version, stats, !memcmp(req, expected, sizeof req));
	uint64_t key[34] = {version + (2ULL << 32)}, want[34] = {key[0]};
	key[4] = 123;
	int lookup = ask(path, DIR_STATS, key);
	printf("%s key %d cleared %d\n", path, lookup, !memcmp(key, want, sizeof key));
}

int main(void) {
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/dirstats.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir) || chdir(dir) || mkdir("d", 0700)) return 1;
	totals("d", 0);
	if (mkdir("d/sub", 0700)) return 1;
	int fd = open("d/sub/file", O_CREAT | O_RDWR, 0600);
	if (fd < 0 || write(fd, "a", 1) != 1 || close(fd)) return 1;
	if (symlink("sub/file", "d/sym") || link("d/sub/file", "d/link")) return 1;
	totals("d", 3);
	if (unlink("d/link")) return 1;
	totals("d/sub", 1);
	totals("d/sub/file", 2);
	uint64_t req[34] = {3, 1}, ext[5] = {1};
	printf("maintained only %d extended %d\n", ask("d", DIR_STATS, req), ask("d", GET_SIZE_EXT, ext));
	req[1] = 4;
	printf("bad flags %d dev %d null %d\n", ask("d", DIR_STATS, req),
	       ask("/dev", GET_SIZE, ext), ask("/dev/null", GET_SIZE, ext));
	if (unlink("d/sub/file") || unlink("d/sym")) return 1;
	totals("d", 2);
	return rmdir("d/sub") || rmdir("d") || chdir("/") || rmdir(dir);
}
