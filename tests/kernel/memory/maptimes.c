// APFS timestamps on writeback through a shared mapping, including
// descriptor writes and aliases. Check changes, never absolute times.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

extern kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t,
                                 int, mem_entry_name_port_t, memory_object_offset_t, boolean_t,
                                 vm_prot_t, vm_prot_t, vm_inherit_t);
extern kern_return_t mach_vm_remap(vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t,
                                   int, vm_map_t, mach_vm_address_t, boolean_t, vm_prot_t *,
                                   vm_prot_t *, vm_inherit_t);

#define check(x) do { if (!(x)) { perror(#x); exit(1); } } while (0)

static struct stat before;
static int fd, page;

static int differs(struct timespec a, struct timespec b) {
	return a.tv_sec != b.tv_sec || a.tv_nsec != b.tv_nsec;
}

static void changes(const char *name) {
	struct stat now;
	check(!fstat(fd, &now));
	printf(" %s=%c%c", name, differs(before.st_mtimespec, now.st_mtimespec) ? 'm' : '-',
	       differs(before.st_ctimespec, now.st_ctimespec) ? 'c' : '-');
	before = now;
}

static int open_file(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/maptimes.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	fd = mkstemp(path);
	check(fd >= 0);
	check(!ftruncate(fd, page * 3));
	check(!fsync(fd));
	int reader = open(path, O_RDONLY);
	check(reader >= 0);
	check(!unlink(path));
	check(!fstat(fd, &before));
	return reader;
}

static void sync_page(volatile char *at, int flags, const char *name) {
	check(!msync((void *)at, 1, flags));
	changes(name);
}

static void writes(void) {
	int reader = open_file();
	volatile char *p = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	volatile char *alias = mmap(NULL, page, PROT_READ, MAP_SHARED, reader, page);
	check(p != MAP_FAILED && alias != MAP_FAILED);
	printf("shared");
	sync_page(alias, MS_SYNC, "clean");
	p[page] = 'a';
	changes("store");
	char c;
	check(pread(reader, &c, 1, page) == 1 && c == 'a');
	changes("pread");
	sync_page(p, MS_SYNC, "adjacent");
	sync_page(alias, MS_SYNC, "alias");
	sync_page(p + page, MS_SYNC, "repeat");
	printf("\nwriteback");
	p[page] = 'a';
	sync_page(alias, MS_SYNC, "same");
	p[page] = 'b';
	sync_page(alias, MS_ASYNC, "async");
	p[page] = 'c';
	sync_page(alias, MS_INVALIDATE, "invalidate");
	p[page] = 'd';
	check(!fsync(fd));
	changes("fsync");
	sync_page(alias, MS_SYNC, "after");
	check(!munmap((void *)p, 3 * page));
	changes("writer-gone");
	check(!munmap((void *)alias, page));
	changes("last");
	putchar('\n');
	close(reader);
	close(fd);
}

// A metadata edit between an implicit writeback and msync advances
// ctime without exposing the host write's mtime.
static void metadata(void) {
	int reader = open_file();
	volatile char *p = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	check(p != MAP_FAILED);
	*p = 'x';
	char c;
	check(pread(reader, &c, 1, 0) == 1 && c == 'x');
	printf("metadata");
	changes("read");
	check(!fchown(fd, getuid(), (gid_t)-1));
	changes("owner");
	check(!fchmod(fd, 0640));
	changes("mode");
	sync_page(p, MS_SYNC, "sync");
	printf(" equal=%d", !differs(before.st_mtimespec, before.st_ctimespec));
	check(!munmap((void *)p, page));
	changes("last");
	putchar('\n');
	close(reader);
	close(fd);
}

static void descriptor(int writable) {
	int reader = open_file();
	volatile char *p = mmap(NULL, page, PROT_READ, MAP_SHARED, reader, 0);
	check(p != MAP_FAILED);
	if (writable) {
		// A read-only view on an O_RDWR descriptor can acquire write access.
		void *other = mmap(NULL, page, PROT_READ, MAP_SHARED, fd, page);
		check(other != MAP_FAILED);
		check(!munmap(other, page));
	}
	int q = kqueue();
	check(q >= 0);
	struct kevent e;
	EV_SET(&e, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE, 0, NULL);
	check(!kevent(q, &e, 1, NULL, 0, NULL));
	check(pwrite(fd, "z", 1, 0) == 1);
	check(kevent(q, NULL, 0, &e, 1, &(struct timespec){0, 50000000}) == 1);
	check(!fstat(fd, &before));
	printf("descriptor %s", writable ? "was writable" : "read-only");
	sync_page(p, MS_SYNC, "sync");
	int n = kevent(q, NULL, 0, &e, 1, &(struct timespec){0, 50000000});
	check(n >= 0);
	printf(" note-write=%d", n && (e.fflags & NOTE_WRITE));
	// APFS writes back dirty pages before rejecting a misaligned punch.
	check(pwrite(fd, "x", 1, 0) == 1);
	check(!fstat(fd, &before));
	fpunchhole_t hole = {0, 0, 1, 4096};
	check(fcntl(fd, F_PUNCHHOLE, &hole) < 0 && errno == EINVAL);
	changes("punch");
	check(!munmap((void *)p, page));
	changes("last");
	putchar('\n');
	close(q);
	close(reader);
	close(fd);
}

// Both Mach calls alias a nonzero offset into the file. A live memory
// entry keeps a reference even after the last virtual address is gone.
static void mach_alias(int named) {
	int reader = open_file();
	volatile char *p = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, page);
	check(p != MAP_FAILED);
	mach_port_t task = mach_task_self(), entry = MACH_PORT_NULL;
	mach_vm_address_t addr = 0;
	vm_prot_t rw = VM_PROT_READ | VM_PROT_WRITE;
	if (named) {
		memory_object_size_t size = page;
		check(!mach_make_memory_entry_64(task, &size, (memory_object_offset_t)(p + page), rw, &entry, 0));
		check(!mach_vm_map(task, &addr, page, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE, rw, rw, VM_INHERIT_NONE));
	} else {
		vm_prot_t cur, max;
		check(!mach_vm_remap(task, &addr, page, 0, VM_FLAGS_ANYWHERE, task,
		                     (mach_vm_address_t)(p + page), FALSE, &cur, &max, VM_INHERIT_NONE));
	}
	volatile char *alias = (volatile char *)addr;
	printf("%s", named ? "memory entry" : "remap");
	p[page] = 'y';
	check(*alias == 'y');
	sync_page(alias, MS_SYNC, "alias");
	*alias = 'z';
	check(p[page] == 'z');
	sync_page(p + page, MS_SYNC, "original");
	check(!munmap((void *)p, 2 * page));
	changes("first");
	*alias = 'v';
	check(!munmap((void *)alias, page));
	changes("last");
	if (named) {
		check(!mach_port_deallocate(task, entry));
		changes("release");
	}
	char c;
	check(pread(reader, &c, 1, 2 * page) == 1 && c == 'v');
	check(!fsync(fd));
	changes("fsync");
	putchar('\n');
	close(reader);
	close(fd);
}

int main(void) {
	page = getpagesize();
	writes();
	metadata();
	descriptor(0);
	descriptor(1);
	mach_alias(0);
	mach_alias(1);
}
