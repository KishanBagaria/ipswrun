// F_PUNCHHOLE on APFS. Even a rejected unaligned range can write back
// and invalidate the overlapping VM page before the filesystem refuses it.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static void check(int n) {
	if (n < 0) { perror("punch"); exit(1); }
}
static int punch(int fd, fpunchhole_t *a) {
	return fcntl(fd, F_PUNCHHOLE, a) < 0 ? errno : 0;
}
static int event(int q) {
	struct kevent e;
	int n = kevent(q, NULL, 0, &e, 1, &(struct timespec){0});
	check(n);
	return n ? e.fflags : 0;
}

int main(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/punch.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	int f = mkstemp(path), ro = open(path, O_RDONLY), q = kqueue(), pipefd[2];
	check(f); check(ro); check(q); check(pipe(pipefd));
	check(unlink(path));
	fpunchhole_t a = {0,0,0,4096};
	int fd[] = {-1, ro, open("/", O_RDONLY), pipefd[0], pipefd[1], q, open("/dev/null", O_RDWR), f};
	for (int i = 0; i < sizeof fd / sizeof *fd; i++)
		printf("fd%d null%d valid%d\n", i, punch(fd[i], NULL), punch(fd[i], &a));

	int page = getpagesize(), size = 3 * page;
	char *data = malloc(size);
	memset(data, 'x', size);
	if (write(f, data, size) != size) return 2;
	volatile char *m = mmap(NULL, size, PROT_READ|PROT_WRITE, MAP_SHARED, f, 0);
	volatile char *alias = mmap(NULL, page, PROT_READ, MAP_SHARED, f, page);
	if (m == MAP_FAILED || alias == MAP_FAILED) return 3;
	struct kevent ev;
	EV_SET(&ev, f, EVFILT_VNODE, EV_ADD|EV_CLEAR, NOTE_WRITE|NOTE_ATTRIB|NOTE_EXTEND, 0, NULL);
	check(kevent(q, &ev, 1, NULL, 0, NULL));
	fpunchhole_t cases[] = {
		{0,0,-1,0}, {0,0,0,-1}, {0,0,1,0}, {0,0,size+1,1},
		{0,0,0,1LL<<55}, {0,0,(1LL<<55)-1,1}, {0,0,(1LL<<55)-1,0},
		{1,0,0,4096}, {2,0,0,4096}, {0,1,0,4096},
		{0,0,page+1,4096}, {0,0,page,1}, {0,0,page+4096,4096},
		{0,0,page,page}, {0,0,2*page,page+1}, {0,0,0,size}
	};
	for (int i = 0; i < sizeof cases / sizeof *cases; i++) {
		if (pwrite(f, data, size, 0) != size) return 4;
		check(fsync(f));
		m[page] = 'a'; m[page+4096] = 'b';
		if (*alias != 'a') return 5;
		event(q);
		struct stat before;
		check(fstat(f, &before));
		int err = punch(f, &cases[i]), hint = event(q);
		char bits[3];
		check(mincore((void *)m, size, bits));
		struct stat st;
		check(fstat(f, &st));
		if (i == 10 || i == 11)
			printf("unaligned mtime %d\n", before.st_mtimespec.tv_sec != st.st_mtimespec.tv_sec ||
				before.st_mtimespec.tv_nsec != st.st_mtimespec.tv_nsec);
		printf("%d err%d event%d middle%02x size%lld data%d/%d/%d/%d", i, err, hint,
			bits[1], st.st_size, m[0], *alias, m[page+4096], m[size-1]);
		if (pread(f, data, size, 0) != size || memcmp(data, (void *)m, size)) return 6;
		memset(data, 'x', size);
		check(msync((void *)alias, page, MS_SYNC));
		printf(" sync%d\n", event(q));
	}
	for (int i = 0; i < 4; i++) {
		a = (fpunchhole_t){0,0,page,page};
		if (pwrite(f, "x", 1, page) != 1) return 9;
		event(q);
		if (punch(f, &a)) return 10;
		char before, after;
		check(mincore((void *)alias, page, &before));
		if (i & 1) check(lseek(f, page, SEEK_SET));
		if (i < 2) {
			if ((i ? read(f, data, 1) : pread(f, data, 1, page)) != 1) return 11;
		} else {
			if ((i == 3 ? write(f, "z", 1) : pwrite(f, "z", 1, page)) != 1) return 12;
		}
		check(mincore((void *)alias, page, &after));
		printf("refill%d event%d before%02x after%02x data%d\n", i, event(q), before, after, i < 2 ? data[0] : *alias);
	}
	check(ftruncate(f, 7000));
	if (pwrite(f, "x", 1, 6999) != 1) return 7;
	for (int len = 2903; len <= 2904; len++) {
		a = (fpunchhole_t){0,0,4096,len};
		int err = punch(f, &a);
		if (pread(f, data, 1, 6999) != 1) return 8;
		printf("tail%d err%d data%d\n", len, err, data[0]);
	}
}
