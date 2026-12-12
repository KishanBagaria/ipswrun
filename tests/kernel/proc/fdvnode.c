// PROC_PIDFDVNODEINFO returns the prefix of PROC_PIDFDVNODEPATHINFO.
// The iOS SDK omits sys/proc_info.h.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern int proc_pidfdinfo(int, int, int, void *, int);
extern int guarded_open_np(const char *, const uint64_t *, unsigned, int, ...);
extern int guarded_close_np(int, const uint64_t *);

struct info {
	uint32_t flags, status;
	int64_t offset;
	int32_t type;
	uint32_t guard;
	uint32_t dev;
	uint16_t mode, links;
	uint64_t inode;
	uint32_t uid, gid;
	int64_t times[8], size, blocks;
	uint32_t blksize, fileflags, gen, rdev;
	int64_t spare[2];
	int32_t vnode, pad;
	uint32_t fsid[2];
};
_Static_assert(sizeof(struct info) == 176, "vnode_fdinfo");

static void show(const char *label, int fd) {
	struct { struct info info; uint64_t tail; } result;
	memset(&result, 0xff, sizeof result);
	struct stat st;
	char full[1200];
	int n = proc_pidfdinfo(getpid(), fd, 1, &result, sizeof result);
	if (n != sizeof result.info || fstat(fd, &st) || result.tail != UINT64_MAX) exit(2);
	struct info v = result.info;
	int path = proc_pidfdinfo(getpid(), fd, 2, full, sizeof full);
	printf("%s %d flags %x status %x offset %lld type %d guard %x vnode %d stat %d prefix %d\n",
	       label, n, v.flags, v.status, v.offset, v.type, v.guard, v.vnode,
	       v.mode == st.st_mode && v.inode == st.st_ino && v.size == st.st_size && v.links == st.st_nlink,
	       path == sizeof full && !memcmp(&v, full, sizeof v));
}

static void check(const char *label, int pid, int fd, void *out, int size) {
	errno = 0;
	int n = proc_pidfdinfo(pid, fd, 1, out, size);
	printf("%s %d errno %d\n", label, n, errno);
}

int main(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/fdvnode.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	int fd = mkstemp(path);
	if (fd < 0 || write(fd, "abcd", 4) != 4) return 1;
	show("file", fd);
	int copy = dup(fd);
	if (copy < 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) || lseek(copy, 2, SEEK_SET) != 2) return 1;
	show("shared", fd);
	show("copy", copy);
	if (close(copy) || unlink(path)) return 1;
	show("unlinked", fd);
	int dir = open("/", O_RDONLY);
	show("directory", dir);
	close(dir);
	uint64_t guard = 1234;
	int dev = guarded_open_np("/dev/null", &guard, 3, O_CLOEXEC | O_RDONLY);
	show("device", dev);
	printf("guarded descriptor flags %d\n", fcntl(dev, F_GETFD));
	if (guarded_close_np(dev, &guard)) return 1;
	int ends[2];
	if (pipe(ends)) return 1;
	struct info out;
	int pid = getpid(), size = sizeof out;
	check("exact", pid, fd, &out, size);
	check("short", pid, fd, &out, size-1);
	check("null", pid, fd, NULL, size);
	check("pipe", pid, ends[0], &out, size);
	check("negative", pid, -1, &out, size);
	check("missing", 999999, fd, &out, size);
	check("short missing", 999999, fd, NULL, 0);
	close(ends[0]);
	close(ends[1]);
	close(fd);
	check("closed", pid, fd, &out, size);
	return 0;
}
