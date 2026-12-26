// APFS timestamps on writeback through a shared mapping, including
// descriptor writes and aliases. Check changes, never absolute times.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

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

int main(void) {
	page = getpagesize();
	writes();
	descriptor(0);
	descriptor(1);
}
