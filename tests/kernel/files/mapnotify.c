// Guest only. Watch just FSE_CONTENT_MODIFIED in this guest. The native
// comparison uses an FSEventStream restricted to the test directory.
#include <fcntl.h>
#include <mach/mach.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define check(x) do { if (!(x)) { perror(#x); exit(1); } } while (0)

typedef struct {
	int8_t *list;
	int32_t count, depth;
	int32_t *fd;
} clone_args;

static int watch(void) {
	int dev = open("/dev/fsevents", O_RDONLY);
	check(dev >= 0);
	int8_t want[16] = {[4] = 1};
	int32_t fd = -1;
	clone_args args = {want, sizeof want, 64, &fd};
	check(!ioctl(dev, _IOW('s', 1, clone_args), &args));
	close(dev);
	return fd;
}

static int modified(int fd, const char *path) {
	struct pollfd p = {fd, POLLIN, 0};
	int n = poll(&p, 1, 0);
	check(n >= 0);
	if (!n)
		return 0;
	unsigned char buf[8192];
	ssize_t end = read(fd, buf, sizeof buf);
	int32_t kind, pid;
	check(end > 12);
	memcpy(&kind, buf, 4);
	memcpy(&pid, buf + 4, 4);
	check(kind == 4 && pid == getpid());
	// Exactly one event with this name, including any volume prefix.
	for (ssize_t i = 8; i + 2 <= end;) {
		uint16_t tag, len;
		memcpy(&tag, buf + i, 2);
		if (tag == 0xb33f) {
			check(i + 2 == end);
			return 1;
		}
		check(i + 4 <= end);
		memcpy(&len, buf + i + 2, 2);
		check(i + 4 + len <= end);
		if (i == 8) {
			size_t suffix = strlen(path) + 1;
			check(tag == 2 && len >= suffix);
			check(!memcmp(buf + i + 4 + len - suffix, path, suffix));
		}
		i += 4 + len;
	}
	check(0);
}

enum action { reader, private, writable, dirty, rename_file, unlink_file, replace, memory_entry };

static void run(const char *name, enum action action, int late) {
	char path[] = "/tmp/mapnotify.XXXXXX", moved[64];
	int page = getpagesize();
	int fd = mkstemp(path);
	check(fd >= 0);
	check(!ftruncate(fd, 3 * page));
	close(fd);
	int ro = open(path, O_RDONLY);
	fd = open(path, action == reader ? O_RDONLY : O_RDWR);
	check(ro >= 0 && fd >= 0);
	int w = late ? -1 : watch();
	int prot = action == reader || action == writable ? PROT_READ : PROT_READ | PROT_WRITE;
	char *p = mmap(NULL, 2 * page, prot, action == private ? MAP_PRIVATE : MAP_SHARED, fd, 0);
	char *other = mmap(NULL, page, PROT_READ, MAP_SHARED, ro, 2 * page);
	check(p != MAP_FAILED && other != MAP_FAILED);
	check(!close(fd) && !close(ro));
	if (late)
		w = watch();
	mach_port_t entry = MACH_PORT_NULL;
	if (action == memory_entry) {
		memory_object_size_t size = page;
		check(!mach_make_memory_entry_64(mach_task_self(), &size, (memory_object_offset_t)p,
		                                 VM_PROT_READ | VM_PROT_WRITE, &entry, 0));
	}
	if (action == dirty || action == private) {
		*p = 1;
		check(!msync(p, page, MS_SYNC));
	}
	const char *at = path;
	if (action == rename_file) {
		snprintf(moved, sizeof moved, "%s.moved", path);
		check(!rename(path, moved));
		at = moved;
	}
	if (action == unlink_file)
		check(!unlink(path));
	printf("%s before=%d", name, modified(w, at));
	check(!munmap(p, page));
	check(!munmap(p + page, page));
	printf(" alias=%d", modified(w, at));
	if (action == replace) {
		check(mmap(other, page, PROT_READ, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0) == other);
		printf(" replace=%d", modified(w, at));
	}
	check(!munmap(other, page));
	printf(" last=%d", modified(w, at));
	if (action == memory_entry) {
		check(!mach_port_deallocate(mach_task_self(), entry));
		printf(" release=%d", modified(w, at));
	}
	putchar('\n');
	close(w);
	if (action != unlink_file)
		check(!unlink(at));
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only"))
		return 1;
	run("read-only descriptor", reader, 0);
	run("private", private, 1);
	run("read-only view", writable, 0);
	run("msync", dirty, 0);
	run("renamed", rename_file, 1);
	run("unlinked", unlink_file, 1);
	run("fixed", replace, 1);
	run("memory entry", memory_entry, 0);
}
