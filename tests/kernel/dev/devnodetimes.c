// A device's node is of its device's number, on /dev's volume, and its times are those its file
// system keeps: made at the second the machine came up, of no time it was born; of /dev/zero, a
// read moving its time of access and a write its times of modification and change; and a time
// asked to move in the second it was last moved in being left until the node is next asked
// about, and then being of that second, at the microseconds of when it was asked about. And stat
// and lstat of /dev/null at once say the same of it. A read or a write of nothing moves the
// times as any does; one refused for the descriptor's mode does not; and one of several pieces
// moves them once.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

static long long us(struct timespec t) { return t.tv_sec * 1000000LL + t.tv_nsec / 1000; }
static long long now(void) {
	struct timeval tv;
	gettimeofday(&tv, 0);
	return tv.tv_sec * 1000000LL + tv.tv_usec;
}

// early waits for the start of a second, so that what follows is within it.
static void early(void) {
	while (now() % 1000000 > 100000) usleep(20000);
}

// settled waits until a second after path's times were last asked about, and then for the start
// of a second, so that a time asked to move is moved at once.
static void settled(const char *path) {
	struct stat st;
	stat(path, &st);
	usleep(1100000);
	early();
}

// moved says what a call said and whether path's time of access (or of modification) was then
// when it is asked about a second later, so that a time left for later would be another.
static void moved(const char *label, const char *path, int modify, long r, int error, long long before, long long after) {
	struct stat st;
	usleep(1100000);
	if (stat(path, &st)) return;
	long long t = us(modify ? st.st_mtimespec : st.st_atimespec);
	printf("%s: %ld errno %d, moved then %d\n", label, r, r < 0 ? error : 0, t >= before && t <= after);
}

#define CALL(label, path, modify, call) \
	do { \
		settled(path); \
		long long before = now(); \
		errno = 0; \
		long r = (call); \
		int error = errno; \
		moved(label, path, modify, r, error, before, now()); \
	} while (0)

int main(void) {
	struct timeval boot;
	size_t size = sizeof boot;
	struct stat st;
	// /dev/urandom, which nothing writes, as /dev/zero was made.
	if (sysctlbyname("kern.boottime", &boot, &size, 0, 0) || stat("/dev/urandom", &st)) return 1;
	printf("made at a second no later than the boot's: %d\n", st.st_ctimespec.tv_nsec == 0 && st.st_ctimespec.tv_sec <= boot.tv_sec && boot.tv_sec - st.st_ctimespec.tv_sec < 60);
	printf("modified when made: %d\n", us(st.st_mtimespec) == us(st.st_ctimespec));
	printf("born: %d\n", st.st_birthtimespec.tv_sec != 0 || st.st_birthtimespec.tv_nsec != 0);
	struct statfs fs;
	if (stat("/dev/zero", &st) || statfs("/dev", &fs)) return 1;
	printf("/dev/zero: device %d,%d, on /dev's volume %d, of I/O in %d bytes\n", major(st.st_rdev), minor(st.st_rdev), st.st_dev == fs.f_fsid.val[0], st.st_blksize);
	int fd = open("/dev/zero", O_RDWR);
	char c = 0;
	if (fd < 0) return 2;

	early();
	long long before = now();
	read(fd, &c, 1);
	long long after = now();
	struct stat was = st;
	if (fstat(fd, &st)) return 3;
	printf("read: accessed then %d, modified as before %d, changed as before %d\n", us(st.st_atimespec) >= before && us(st.st_atimespec) <= after,
	       us(st.st_mtimespec) == us(was.st_mtimespec), us(st.st_ctimespec) == us(was.st_ctimespec));
	read(fd, &c, 1);
	usleep(300000);
	before = now();
	if (fstat(fd, &st)) return 4;
	after = now();
	printf("read again in that second: accessed when asked %d\n", us(st.st_atimespec) >= before && us(st.st_atimespec) <= after);
	was = st;
	if (fstat(fd, &st)) return 5;
	printf("asked again: the same %d\n", us(st.st_atimespec) == us(was.st_atimespec));

	early();
	before = now();
	write(fd, &c, 1);
	after = now();
	was = st;
	if (stat("/dev/zero", &st)) return 6;
	printf("write: modified then %d, changed with it %d, accessed as before %d\n", us(st.st_mtimespec) >= before && us(st.st_mtimespec) <= after,
	       us(st.st_ctimespec) == us(st.st_mtimespec), us(st.st_atimespec) == us(was.st_atimespec));
	write(fd, &c, 1);
	usleep(300000);
	before = now();
	if (stat("/dev/zero", &st)) return 7;
	after = now();
	printf("written again in that second: modified when asked %d, changed with it %d\n", us(st.st_mtimespec) >= before && us(st.st_mtimespec) <= after,
	       us(st.st_ctimespec) == us(st.st_mtimespec));
	close(fd);

	struct stat again;
	int same = 1;
	for (int i = 0; i < 50 && same; i++) {
		if (stat("/dev/null", &st) || lstat("/dev/null", &again)) return 8;
		same = us(st.st_atimespec) == us(again.st_atimespec) && us(st.st_mtimespec) == us(again.st_mtimespec) && us(st.st_ctimespec) == us(again.st_ctimespec);
	}
	printf("stat and lstat of /dev/null at once: the same %d\n", same);

	int rd = open("/dev/null", O_RDONLY), wr = open("/dev/null", O_WRONLY), rw = open("/dev/null", O_RDWR), z = open("/dev/zero", O_RDWR);
	if (rd < 0 || wr < 0 || rw < 0 || z < 0) return 9;
	char two[2][4];
	struct iovec pieces[2] = {{two[0], 4}, {two[1], 4}};
	CALL("/dev/null, a read of nothing", "/dev/null", 0, read(rw, &c, 0));
	CALL("a read where it is open only to be written", "/dev/null", 0, read(wr, &c, 1));
	CALL("a write of nothing", "/dev/null", 1, write(rw, &c, 0));
	CALL("a write where it is open only to be read", "/dev/null", 1, write(rd, &c, 1));
	CALL("pread at -1", "/dev/null", 0, pread(rw, &c, 1, -1));
	CALL("pwrite at -1", "/dev/null", 1, pwrite(rw, &c, 1, -1));
	CALL("/dev/zero, readv of two pieces", "/dev/zero", 0, readv(z, pieces, 2));
	CALL("preadv of two pieces", "/dev/zero", 0, preadv(z, pieces, 2, 0));
	CALL("writev of two pieces", "/dev/zero", 1, writev(z, pieces, 2));
	CALL("pwritev of two pieces", "/dev/zero", 1, pwritev(z, pieces, 2, 0));
	return 0;
}
