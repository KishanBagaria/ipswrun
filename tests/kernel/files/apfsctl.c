// The private APFS requests used by Spotlight and ManagedAssets. Observe
// their effects through the same inode, a second descriptor, and a child.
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

#define MAINTAIN_SIZE 0x80084a02
#define GET_FLAGS 0x40084a25
#define FAST_PROMOTE 0x80044a2c
#define DEV_BY_ROLE 0xc1044a50
#define DIR_STATS 0xc1104a71
#define VOLUME_STATUS 0x40046818

static int ask(const char *path, unsigned long cmd, void *data, unsigned options) {
	return fsctl(path, cmd, data, options) < 0 ? errno : 0;
}

static void flags(const char *what, const char *path, int fd) {
	uint64_t a = 0, b = 0;
	int err = ask(path, GET_FLAGS, &a, 0);
	int opened = ffsctl(fd, GET_FLAGS, &b, 0) < 0 ? errno : 0;
	printf("%s: %d flags %llx fd %d same %d\n", what, err, a & 0x20006, opened, a == b);
}

static void stats(const char *what, const char *path, unsigned version, unsigned op) {
	uint32_t buf[68] = {version, op}, before[68];
	memcpy(before, buf, sizeof buf);
	int err = ask(path, DIR_STATS, buf, 0);
	printf("%s: %d unchanged %d\n", what, err, !memcmp(before, buf, sizeof buf));
}

int main(void) {
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/apfsctl.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir) || chdir(dir) || mkdir("folder", 0700)) return 1;
	int d = open("folder", O_RDONLY), f = open("folder/db", O_CREAT | O_RDWR, 0600);
	if (d < 0 || f < 0) return 1;
	uint64_t zero = 0;
	uint32_t one = 1;
	flags("original", "folder/db", f);
	printf("promote %d\n", ask("folder/db", FAST_PROMOTE, &one, 4));
	flags("promoted", "folder/db", f);
	printf("clear %d\n", ffsctl(f, FAST_PROMOTE, &zero, 0) < 0 ? errno : 0);
	flags("cleared", "folder/db", f);
	printf("maintain file %d directory %d\n", ask("folder/db", MAINTAIN_SIZE, &zero, 0),
	       ask("folder", MAINTAIN_SIZE, &zero, 0));
	flags("origin", "folder", d);
	flags("child", "folder/db", f);
	stats("remove", "folder", 3, 3);
	flags("removed", "folder", d);
	flags("former child", "folder/db", f);
	stats("enable", "folder", 3, 1);
	flags("enabled", "folder", d);
	int child = open("folder/new", O_CREAT | O_RDWR, 0600);
	if (child < 0) return 1;
	flags("new child", "folder/new", child);
	stats("wrong type", "folder/db", 3, 1);
	stats("bad version", "folder", 4, 1);
	stats("devfs", "/dev", 3, 1);
	stats("device", "/dev/null", 3, 1);
	printf("null input %d\n", ask("folder", DIR_STATS, NULL, 0));
	uint16_t role[130] = {1, 0x40};
	printf("device by role %d\n", ask("/", DEV_BY_ROLE, role, 0));
	const char *paths[] = {"/", "folder", "/dev", "/dev/null"};
	for (int i = 0; i < 4; i++) {
		uint32_t status = 123;
		int err = ask(paths[i], VOLUME_STATUS, &status, 0);
		printf("status %s: %d value %u\n", paths[i], err, status);
	}
	close(child);
	close(f);
	close(d);
	if (unlink("folder/new") || unlink("folder/db") || rmdir("folder") || chdir("/") || rmdir(dir)) return 1;
	return 0;
}
