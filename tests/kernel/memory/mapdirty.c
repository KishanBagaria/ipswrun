// VM dirty bits are page-specific and shared across aliases, including
// writes whose final value is unchanged. Use volatile for actual stores.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <unistd.h>

static int q;
static void check(int result) {
	if (result < 0) { perror("mapdirty"); exit(1); }
}
static void syncPage(const char *name, volatile char *page) {
	check(msync((void *)page, 1, MS_SYNC));
	struct kevent e;
	int n = kevent(q, NULL, 0, &e, 1, &(struct timespec){0});
	check(n);
	printf("%s %d\n", name, n && (e.fflags & NOTE_WRITE));
}

int main(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/dirty.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	int fd = mkstemp(path);
	check(fd);
	int size = getpagesize();
	check(ftruncate(fd, 3 * size));
	volatile char *all = mmap(NULL, 3 * size, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
	volatile char *mid = mmap(NULL, size, PROT_READ|PROT_WRITE, MAP_SHARED, fd, size);
	volatile char *ro = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, size);
	if (all == MAP_FAILED || mid == MAP_FAILED || ro == MAP_FAILED) return 2;
	q = kqueue();
	check(q);
	struct kevent e;
	EV_SET(&e, fd, EVFILT_VNODE, EV_ADD|EV_CLEAR, NOTE_WRITE, 0, NULL);
	check(kevent(q, &e, 1, NULL, 0, NULL));
	(void)all[0];
	(void)mid[0];
	syncPage("read", ro);
	mid[0] = 0;
	syncPage("adjacent", all);
	syncPage("same", ro);
	syncPage("clean", mid);
	mid[0] = 0;
	syncPage("repeat", all + size);
	all[size] = 1;
	all[size] = 0;
	syncPage("restored", mid);
	all[size] = mid[0];
	mid[1] = 0;
	syncPage("aliases", mid);
	all[size+1] = 0;
	syncPage("other alias", ro);
	mid[2] = 0;
	check(fsync(fd));
	syncPage("fsync", mid);
	mid[3] = 0;
	syncPage("after fsync", mid);
	check(mprotect((void *)mid, size, PROT_READ));
	check(mprotect((void *)mid, size, PROT_READ|PROT_WRITE));
	syncPage("protect", mid);
	mid[4] = 0;
	syncPage("after protect", ro);
	check(pread(fd, (void *)mid, 1, 0));
	syncPage("copyout", ro);
	all[0] = 0;
	all[size*2] = 0;
	syncPage("last", all + size*2);
	syncPage("middle", mid);
	syncPage("first", all);
	mid[0] = 0;
	check(munmap((void *)mid, size));
	syncPage("unmapped writer", ro);
	// Drain pwrite's own event before checking the subsequent msync.
	int flags[] = {MS_SYNC, MS_ASYNC, MS_INVALIDATE, MS_SYNC};
	for (int i = 0; i < 4; i++) {
		check(pwrite(fd, "v", 1, size));
		if (i == 0) check(fsync(fd));
		check(kevent(q, NULL, 0, &e, 1, &(struct timespec){0}));
		check(msync((void *)ro, 1, flags[i]));
		int n = kevent(q, NULL, 0, &e, 1, &(struct timespec){0, 50000000});
		check(n);
		printf("pwrite flag %d fsync %d event %d\n", flags[i], i == 0, n && (e.fflags & NOTE_WRITE));
		syncPage("clean again", ro);
	}
	check(munmap((void *)ro, size));
	check(munmap((void *)all, 3 * size));
	check(close(q));
	check(close(fd));
	return unlink(path);
}
