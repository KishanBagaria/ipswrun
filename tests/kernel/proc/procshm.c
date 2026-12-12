// XNU reports the latest mapping for the open file, shared by duplicates
// and fileports. A separate shm_open has a separate mapping address.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

extern int __proc_info(int, int, int, uint64_t, void *, int);
extern int fileport_makeport(int, mach_port_t *);

struct info {
	uint32_t flags, status;
	int64_t offset;
	uint32_t type, guard;
	uint32_t dev;
	uint16_t mode, links;
	uint64_t inode;
	uint32_t uid, gid;
	int64_t times[8], size, rest[5];
	uint64_t addr;
	char name[1024];
};
_Static_assert(sizeof(struct info) == 1192, "pshm_fdinfo");

static char name[32];

static void show(const char *label, int call, uint32_t handle, void *expected) {
	struct { struct info v; uint64_t tail; } result;
	memset(&result, 0xff, sizeof result);
	int n = __proc_info(call, getpid(), 5, handle, &result, sizeof result);
	if (n != sizeof result.v || result.tail != UINT64_MAX) {
		printf("%s error %d %d\n", label, n, errno);
		exit(2);
	}
	struct info v = result.v;
	printf("%s %d flags %x status %x type %d mode %o size %lld owner %d addr %d name %d",
	       label, n, v.flags, v.status, v.type, v.mode, v.size,
	       v.uid == getuid() && v.gid == getgid(), v.addr == (uintptr_t)expected,
	       !strncmp(v.name, name, sizeof v.name));
	v.flags = v.status = v.type = v.mode = v.size = v.uid = v.gid = v.addr = 0;
	memset(v.name, 0, strlen(name));
	printf(" zero %d\n", !memcmp(&v, &(struct info){0}, sizeof v));
}

static void check(const char *label, int call, uint32_t handle, void *out, int size) {
	errno = 0;
	int r = __proc_info(call, getpid(), 5, handle, out, size);
	printf("%s %d errno %d\n", label, r, errno);
}

int main(void) {
	snprintf(name, sizeof name, "/procshm.%d", getpid());
	int fd = shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
	if (fd < 0) return 1;
	int other = shm_open(name, O_RDONLY, 0);
	if (shm_unlink(name) || other < 0) return 1;
	show("new", 3, fd, NULL);
	int pg = getpagesize();
	if (ftruncate(fd, pg + 1)) return 3;
	int copy = dup(fd);
	show("sized", 3, fd, NULL);
	show("duplicate", 3, copy, NULL);
	void *first = mmap(NULL, pg, PROT_READ, MAP_SHARED, copy, 0);
	if (first == MAP_FAILED) return 4;
	show("mapped", 3, fd, first);
	show("other", 3, other, NULL);
	mach_port_t port;
	if (fileport_makeport(fd, &port)) return 5;
	close(copy);
	show("fileport", 6, port, first);
	void *second = mmap(NULL, pg, PROT_READ, MAP_SHARED, fd, pg);
	if (second == MAP_FAILED || munmap(second, pg)) return 6;
	show("unmapped", 3, fd, second);
	close(fd);
	show("port alone", 6, port, second);
	struct info out;
	int size = sizeof out;
	check("short", 3, other, &out, size-1);
	check("fault", 3, other, NULL, size);
	check("closed", 3, fd, &out, size);
	check("port short", 6, port, &out, size-1);
	check("port fault", 6, port, NULL, size);
	check("not fileport", 6, mach_task_self(), &out, size);
	int dev = open("/dev/null", O_RDONLY);
	mach_port_t bad;
	if (dev < 0 || fileport_makeport(dev, &bad)) return 7;
	check("wrong type", 3, dev, &out, size);
	check("port wrong type", 6, bad, &out, size);
	mach_port_deallocate(mach_task_self(), bad);
	mach_port_deallocate(mach_task_self(), port);
	close(dev);
	close(other);
	return munmap(first, pg);
}
