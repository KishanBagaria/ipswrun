// /dev/fsevents, the device by which the kernel tells of every change to a file: what it and
// the descriptor it gives a watcher answer, and what is told of each kind of change, read
// back by the process that made it. It is root's, so this is run as root. Of a change it says
// the kind, the file's name, its mode and owner and whether its numbers are those stat says,
// and never a pid, a time or a number of the file's. It prints the same on a Mac as under
// ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <sys/clonefile.h>
#include <poll.h>
#include <sys/select.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/attr.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <sys/acl.h>
#include <unistd.h>

extern int fsctl(const char *, unsigned long, void *, unsigned int);
extern int ffsctl(int, unsigned long, void *, unsigned int);
// The guarded calls, which no header a program may use declares.
typedef uint64_t guardid_t;
extern int guarded_open_np(const char *, const guardid_t *, unsigned, int, ...);
extern int guarded_close_np(int, const guardid_t *);
extern ssize_t guarded_write_np(int, const guardid_t *, const void *, size_t);
extern ssize_t guarded_pwrite_np(int, const guardid_t *, const void *, size_t, off_t);
extern int guarded_open_dprotected_np(const char *, const guardid_t *, unsigned, int, int, int, ...);

typedef struct {
	int8_t *event_list;
	int32_t num_events;
	int32_t event_queue_depth;
	int32_t *fd;
} clone_args;
#pragma pack(push, 4)
typedef struct {
	uint32_t num_devices;
	dev_t *devices;
} filter_args;
#pragma pack(pop)
#define FSEVENTS_CLONE _IOW('s', 1, clone_args)
#define FSEVENTS_DEVICE_FILTER _IOW('s', 100, filter_args)
#define FSEVENTS_WANT_COMPACT_EVENTS _IO('s', 101)
#define FSEVENTS_WANT_EXTENDED_INFO _IO('s', 102)
#define FSEVENTS_GET_CURRENT_ID _IOR('s', 103, uint64_t)

static char dir[1024], real[1100], path[2][1300];
static int device, watcher, marks;
static pid_t me;

static const char *said(long r) {
	static char text[8][64];
	static int next;
	char *t = text[next++ % 8];
	snprintf(t, 64, "%s", r < 0 ? strerror(errno) : "done");
	return t;
}

static char *P(const char *name) {
	static int next;
	char *p = path[next++ % 2];
	snprintf(p, sizeof path[0], "%s/%s", dir, name);
	return p;
}

static int watch(int8_t *list, int count, int depth) {
	int32_t out = -1;
	clone_args a = {list, count, depth, &out};
	if (ioctl(device, FSEVENTS_CLONE, &a))
		printf("  no watcher: %s\n", strerror(errno));
	return out;
}

// told reads what a watcher is told until it has been told of a directory made as a mark
// after the changes asked about, and says each change to a file of this program's own.
static int lost;

static void told(int fd, const char *what, int marked) {
	static unsigned char buf[65536];
	char mark[32];
	int seen = marked <= 0, any = 0;
	if (marked > 0) {
		snprintf(mark, sizeof mark, "/mark.%d", ++marks);
		mkdir(P(mark + 1), 0700);
	}
	printf("%s:", what);
	do {
		ssize_t n = read(fd, buf, sizeof buf);
		if (n <= 0) {
			printf(" read: %s", n ? strerror(errno) : "nothing");
			break;
		}
		for (ssize_t i = 0; i + 8 <= n;) {
			int32_t kind, pid;
			memcpy(&kind, buf + i, 4), memcpy(&pid, buf + i + 4, 4);
			i += 8;
			char line[4096];
			int o = snprintf(line, sizeof line, " [%d%s", kind, kind == 999 ? " of no process" : pid == me ? "" : " by another"), ours = kind == 999, files = 0;
			for (;;) {
				uint16_t arg, len;
				memcpy(&arg, buf + i, 2);
				i += 2;
				if (arg == 0xb33f)
					break;
				memcpy(&len, buf + i, 2);
				i += 2;
				const char *s = (const char *)buf + i;
				uint32_t v32 = 0;
				uint64_t v64 = 0;
				memcpy(&v32, buf + i, len < 4 ? len : 4), memcpy(&v64, buf + i, len < 8 ? len : 8);
				static struct stat st;
				static int there;
				switch (arg) {
				case 2: {
					size_t lead = strlen("/System/Volumes/Data") + strlen(real);
					int under = !strncmp(s, "/System/Volumes/Data", 20) && !strncmp(s + 20, real, strlen(real)) && len == strlen(s) + 1;
					if (under && marked > 0 && !strcmp(s + lead, mark))
						seen = 1;
					else if (under && strncmp(s + lead, "/mark.", 6))
						ours = 1;
					o += snprintf(line + o, sizeof line - o, "%s \"%s\"", files++ ? " to" : "", under ? s[lead] ? s + lead + 1 : "." : s);
					char at[1300];
					snprintf(at, sizeof at, "%s%s", dir, under ? s + lead : "/?");
					there = !lstat(at, &st);
					break;
				}
				case 9:
					o += snprintf(line + o, sizeof line - o, " device%s", !there ? "" : v32 == (uint32_t)st.st_dev ? " as stat's" : " not stat's");
					break;
				case 7:
					o += snprintf(line + o, sizeof line - o, " number%s", !there ? "" : v64 == st.st_ino ? " as stat's" : " not stat's");
					break;
				case 0xa:
					o += snprintf(line + o, sizeof line - o, " mode %o", v32);
					break;
				case 8:
					o += snprintf(line + o, sizeof line - o, " uid %u", v32);
					break;
				case 0xb:
					o += snprintf(line + o, sizeof line - o, " then %u", v32);
					break;
				case 0xc: {
					uint32_t w[4];
					memcpy(w, buf + i + 8, 16);
					o += snprintf(line + o, sizeof line - o, " in one, of %d bytes: number%s, device%s, mode %o, uid %u, then %u", len, !there ? "" : v64 == st.st_ino ? " as stat's" : " not stat's",
					              !there ? "" : w[0] == (uint32_t)st.st_dev ? " as stat's" : " not stat's", w[1], w[2], w[3]);
					break;
				}
				case 5:
					o += snprintf(line + o, sizeof line - o, " and a time");
					break;
				default:
					o += snprintf(line + o, sizeof line - o, " (%#x, %d bytes)", arg, len);
				}
				i += len;
			}
			lost += kind == 999;
			if (ours && marked >= 0)
				printf("%s]", line), any = 1;
		}
	} while (!seen);
	if (marked < 0)
		printf(" told that changes were lost: %d\n", lost > 0), lost = 0;
	else
		printf("%s\n", any ? "" : " nothing");
	if (marked > 0)
		rmdir(P(mark + 1));
}

static void after(const char *what) { told(watcher, what, 1); }

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	me = getpid();
	struct stat st;
	int r = stat("/dev/fsevents", &st);
	printf("the device: %s, mode %o, root's %d, of kind %d\n", said(r), st.st_mode, st.st_uid == 0 && st.st_gid == 0, major(st.st_rdev));
	if (geteuid()) {
		printf("as a user: opened to read: %s", said(open("/dev/fsevents", O_RDONLY)));
		printf("; to read and write: %s\n", said(open("/dev/fsevents", O_RDWR)));
		return 0;
	}
	device = open("/dev/fsevents", O_RDONLY);
	if (device < 0)
		return 1;
	static char b[4096];
	int8_t all[16];
	memset(all, 1, sizeof all);
	int32_t out = -5;
	clone_args a = {all, 0, 100, &out};
	printf("it is read: %s; written to, opened to read: %s; an ioctl it has not: %s; fstat: %s, mode %o; lseek: %s\n", said(read(device, b, sizeof b)), said(write(device, b, 0)), said(ioctl(device, _IO('s', 9))),
	       said(fstat(device, &st)), st.st_mode, said(lseek(device, 0, SEEK_CUR)));
	printf("a watcher of no kinds: %s", said(ioctl(device, FSEVENTS_CLONE, &a)));
	a.num_events = 4097;
	printf("; of 4097: %s", said(ioctl(device, FSEVENTS_CLONE, &a)));
	a.num_events = 16, a.event_list = (int8_t *)8;
	printf("; with a list that is nowhere: %s", said(ioctl(device, FSEVENTS_CLONE, &a)));
	a.event_list = all, a.fd = (int32_t *)8;
	printf("; with nowhere for its descriptor: %s", said(ioctl(device, FSEVENTS_CLONE, &a)));
	a.fd = &out, a.event_queue_depth = -1;
	printf("; with a queue of -1: %s, and its descriptor is the device's and %d, the one before being that of the watcher there was nowhere to say\n", said(ioctl(device, FSEVENTS_CLONE, &a)), out - device);
	close(out), close(out - 1);
	watcher = watch(all, 16, 4096);
	uint64_t id = 99;
	dev_t devices[2] = {1, 2};
	filter_args f = {257, devices};
	printf("a watcher: fstat: %s; its flags %#x; lseek: %s; written to: %s; read into 2047 bytes: %s\n", said(fstat(watcher, &st)), fcntl(watcher, F_GETFL), said(lseek(watcher, 0, SEEK_CUR)), said(write(watcher, b, 1)),
	       said(read(watcher, b, 2047)));
	printf("its ioctls: the latest change's time: %s, none yet %d; one it has not: %s; the device's own: %s; 257 devices not to be told of: %s", said(ioctl(watcher, FSEVENTS_GET_CURRENT_ID, &id)), id == 0,
	       said(ioctl(watcher, _IO('s', 9))), said(ioctl(watcher, FSEVENTS_CLONE, &a)), said(ioctl(watcher, FSEVENTS_DEVICE_FILTER, &f)));
	f.num_devices = 2, f.devices = (dev_t *)8;
	printf("; a list that is nowhere: %s", said(ioctl(watcher, FSEVENTS_DEVICE_FILTER, &f)));
	f.devices = devices;
	printf("; two: %s", said(ioctl(watcher, FSEVENTS_DEVICE_FILTER, &f)));
	f.num_devices = 0;
	printf("; none: %s; more to be said of a kind: %s\n", said(ioctl(watcher, FSEVENTS_DEVICE_FILTER, &f)), said(ioctl(watcher, FSEVENTS_WANT_EXTENDED_INFO)));

	const char *tmp = getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp";
	snprintf(dir, sizeof dir, "%s%sfsevents.XXXXXX", tmp, tmp[strlen(tmp) - 1] == '/' ? "" : "/");
	if (!mkdtemp(dir) || !realpath(dir, real))
		return 1;
	after("a directory made");
	int h = open(P("a"), O_CREAT | O_WRONLY | O_EXCL, 0644);
	fd_set reading;
	FD_ZERO(&reading);
	FD_SET(watcher, &reading);
	FD_SET(device, &reading);
	struct timeval none = {0, 0};
	struct pollfd asked = {watcher, POLLIN, 0};
	r = select(watcher + 1, &reading, NULL, NULL, &none);
	printf("with a change unread, select says can be read: %d, the watcher %d, the device %d", r, FD_ISSET(watcher, &reading) != 0, FD_ISSET(device, &reading) != 0);
	r = poll(&asked, 1, 0);
	printf("; poll: %d, %#x\n", r, asked.revents);
	after("a file made");
	write(h, "hi", 2);
	after("written to");
	close(h);
	after("and closed");
	h = open(P("a"), O_WRONLY);
	write(h, "", 0);
	close(h);
	after("opened to write, nothing written, closed");
	h = open(P("a"), O_RDONLY);
	read(h, b, 2);
	close(h);
	after("opened, read, closed");
	h = open(P("a"), O_WRONLY | O_TRUNC);
	after("opened and emptied");
	close(h);
	after("and closed");
	h = open(P("a"), O_WRONLY);
	pwrite(h, "x", 1, 0);
	close(h);
	after("written to at a place, closed");
	h = open(P("a"), O_WRONLY);
	struct iovec iv = {"y", 1};
	writev(h, &iv, 1);
	close(h);
	after("written to from a list, closed");
	truncate(P("a"), 10);
	after("cut to a length");
	h = open(P("a"), O_RDWR);
	ftruncate(h, 100);
	after("cut to a length by its descriptor");
	fsync(h);
	close(h);
	after("then synced and closed");
	chmod(P("a"), 0600);
	after("its mode set");
	chown(P("a"), 501, 20);
	after("its owner set");
	struct timeval tv[2] = {{1, 0}, {2, 0}};
	utimes(P("a"), tv);
	after("its times set");
	chflags(P("a"), UF_HIDDEN);
	after("its flags set");
	setxattr(P("a"), "user.x", "v", 1, 0, 0);
	after("an attribute set");
	removexattr(P("a"), "user.x", 0);
	after("and taken off");
	h = open(P("a"), O_RDWR);
	fchmod(h, 0640);
	after("by its descriptor: its mode set");
	fchown(h, 0, 0);
	after("its owner");
	futimes(h, tv);
	after("its times");
	fchflags(h, 0);
	after("its flags");
	fsetxattr(h, "user.x", "v", 1, 0, 0);
	after("an attribute");
	fremovexattr(h, "user.x", 0);
	after("which is taken off");
	close(h);
	after("and it is closed");
	rename(P("a"), P("b"));
	after("renamed");
	close(open(P("c"), O_CREAT | O_WRONLY, 0644));
	rename(P("b"), P("c"));
	after("another made, and the first renamed over it");
	h = open(P("c"), O_WRONLY);
	write(h, "1", 1);
	int h2 = dup(h);
	close(h);
	after("written to, its descriptor copied, the first closed");
	close(h2);
	after("the second closed");
	h = open(P("c"), O_WRONLY);
	write(h, "1", 1);
	rename(P("c"), P("d"));
	close(h);
	after("written to, renamed while open, closed");
	h = open(P("d"), O_WRONLY);
	write(h, "1", 1);
	unlink(P("d"));
	close(h);
	after("written to, unlinked while open, closed");
	h = open(P("d"), O_CREAT | O_WRONLY, 0644);
	write(h, "1", 1);
	close(open(P("d2"), O_CREAT | O_WRONLY, 0644));
	after("written to, and another made");
	rename(P("d2"), P("d"));
	close(h);
	after("the other renamed over it while it is open, then closed");
	unlink(P("d"));
	after("the other removed");
	h = open(P("e"), O_CREAT | O_WRONLY, 0644);
	write(h, "1", 1);
	pid_t child = fork();
	if (!child) {
		write(h, "2", 1);
		close(h);
		_exit(0);
	}
	waitpid(child, NULL, 0);
	after("made and written to, a copy of the process writes and closes its own");
	close(h);
	after("the process closes");
	child = fork();
	if (!child) {
		h = open(P("child"), O_CREAT | O_WRONLY, 0644);
		write(h, "1", 1);
		_exit(0);
	}
	waitpid(child, NULL, 0);
	after("a copy makes a file, writes to it and ends");
	symlink("e", P("s"));
	after("a link by a name made");
	chmod(P("s"), 0600);
	after("the mode set of what it leads to");
	lchown(P("s"), 501, 20);
	after("the owner set of the link");
	unlink(P("s"));
	after("the link unlinked");
	mkdir(P("dir"), 0755);
	close(open(P("dir/in"), O_CREAT | O_WRONLY, 0644));
	after("a directory made and a file in it");
	rename(P("dir"), P("dir2"));
	after("the directory renamed");
	unlink(P("dir2/in"));
	rmdir(P("dir2"));
	after("the file unlinked and the directory removed");
	r = clonefile(P("e"), P("cloned"), 0);
	after("a file copied so as to share its content (clonefile)");
	unlink(P("cloned"));
	after("and the copy unlinked");
	int from = open(P("e"), O_RDONLY);
	r = fclonefileat(from, AT_FDCWD, P("cloned"), 0);
	close(from);
	after("copied so from a descriptor (fclonefileat)");
	unlink(P("cloned"));
	from = open(P("e"), O_WRONLY);
	r = fclonefileat(from, AT_FDCWD, P("cloned"), 0);
	printf("from a descriptor not open to read: %s\n", said(r));
	close(from);
	after("and closed");
	close(open(P("x"), O_CREAT | O_WRONLY, 0640));
	renamex_np(P("e"), P("x"), RENAME_SWAP);
	after("another made, and each renamed for the other");
	renamex_np(P("e"), P("x"), RENAME_SWAP);
	renamex_np(P("x"), P("x2"), RENAME_EXCL);
	after("again, and the other renamed only if nothing is there");
	unlink(P("x2"));
	after("which is unlinked");
	mkfifo(P("fifo"), 0644);
	after("a pipe with a name made");
	unlink(P("fifo"));
	after("and unlinked");

	// The same kind of change again, before the first was read.
	chflags(P("e"), UF_HIDDEN), chflags(P("e"), 0), chflags(P("e"), UF_HIDDEN);
	after("flags set three times unread");
	utimes(P("e"), tv), setxattr(P("e"), "user.x", "v", 1, 0, 0), utimes(P("e"), tv), setxattr(P("e"), "user.x", "w", 1, 0, 0);
	after("times, an attribute, times, the attribute");
	chmod(P("e"), 0644), chmod(P("e"), 0600);
	after("the mode set twice");
	utimes(P("e"), tv), utimes(P("child"), tv), utimes(P("e"), tv);
	after("times of one, of another, of the first");

	// A file made, written to and closed by a guarded descriptor, as opendirectoryd keeps its
	// own, and one that is there opened so.
	guardid_t guard = 0x1234;
	h = guarded_open_np(P("gd"), &guard, 1 | 2, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
	guarded_write_np(h, &guard, "12", 2);
	guarded_close_np(h, &guard);
	after("a file made by a guarded open, written to by its guard and closed");
	h = guarded_open_np(P("gd"), &guard, 1 | 2, O_WRONLY | O_CLOEXEC);
	guarded_pwrite_np(h, &guard, "3", 1, 0);
	guarded_close_np(h, &guard);
	after("opened so again and written at a place");
	h = guarded_open_np(P("gd"), &guard, 1 | 2, O_RDONLY | O_CLOEXEC);
	guarded_close_np(h, &guard);
	after("opened so to read");
	h = guarded_open_np(P("gd"), &guard, 1 | 2, O_WRONLY | O_CLOEXEC);
	guarded_close_np(h, &guard);
	after("opened so to write, and nothing written");
	unlink(P("gd"));
	after("and removed");

	// The same by the opens that say how a file is protected, guarded and not.
	h = open_dprotected_np(P("dp"), O_CREAT | O_WRONLY | O_CLOEXEC, 3, 0, 0644);
	write(h, "12", 2);
	close(h);
	after("a file made by an open that says its protection, written to and closed");
	h = open_dprotected_np(P("dp"), O_WRONLY | O_CLOEXEC, 3, 0);
	close(h);
	after("opened so to write, and nothing written");
	h = open_dprotected_np(P("dp"), O_RDONLY | O_CLOEXEC, 3, 0);
	close(h);
	after("opened so to read");
	unlink(P("dp"));
	after("and removed");
	h = guarded_open_dprotected_np(P("gp"), &guard, 1 | 2, O_CREAT | O_RDWR | O_CLOEXEC, 3, 0, 0644);
	guarded_write_np(h, &guard, "12", 2);
	guarded_close_np(h, &guard);
	after("a file made by a guarded open that says its protection, written to and closed");
	h = guarded_open_dprotected_np(P("gp"), &guard, 1 | 2, O_RDWR | O_CLOEXEC, 3, 0);
	guarded_pwrite_np(h, &guard, "3", 1, 0);
	guarded_close_np(h, &guard);
	after("opened so again and written at a place");
	h = guarded_open_dprotected_np(P("gp"), &guard, 1 | 2, O_RDWR | O_CLOEXEC, 3, 0);
	guarded_close_np(h, &guard);
	after("opened so to write, and nothing written");
	h = guarded_open_dprotected_np(P("gp"), &guard, 1 | 2, O_RDONLY | O_CLOEXEC, 3, 0);
	guarded_close_np(h, &guard);
	after("opened so to read");
	unlink(P("gp"));
	after("and removed");

	// What the library asks by setattrlist: a file's mode and flags set without following a
	// link (lchmod, lchflags), and each asked for outright, of a file and of a link to it.
	close(open(P("sa"), O_CREAT | O_WRONLY, 0644));
	symlink("sa", P("sl"));
	after("a file and a link to it made");
	lchmod(P("sa"), 0600);
	after("the file's mode set, a link not followed (lchmod)");
	lchmod(P("sl"), 0700);
	after("the link's own mode set so");
	lchflags(P("sa"), UF_HIDDEN);
	after("the file's flags set, a link not followed (lchflags)");
	lchflags(P("sa"), 0);
	after("and set back");
	struct attrlist want = {ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_ACCESSMASK, 0, 0, 0, 0};
	uint32_t bits = 0640;
	setattrlist(P("sa"), &want, &bits, sizeof bits, 0);
	after("the mode set by setattrlist");
	setattrlist(P("sl"), &want, &bits, sizeof bits, 0);
	after("the same through the link");
	want.commonattr = ATTR_CMN_FLAGS, bits = UF_NODUMP;
	setattrlist(P("sa"), &want, &bits, sizeof bits, 0);
	after("the flags set by setattrlist");
	want.commonattr = ATTR_CMN_MODTIME;
	struct timespec when = {1000000000, 0};
	setattrlist(P("sa"), &want, &when, sizeof when, 0);
	after("the time it was written set by setattrlist");
	int sf = open(P("sa"), O_RDONLY);
	want.commonattr = ATTR_CMN_ACCESSMASK, bits = 0644;
	fsetattrlist(sf, &want, &bits, sizeof bits, 0);
	after("the mode set by fsetattrlist");
	// Times set, as a copy sets those its original had: when it was written and read, both
	// at once, and when it was read alone. (With when it was made, which a Mac tells of as of
	// when it was written, ipswrun does not keep.)
	struct timespec times[2] = {{1000000000, 0}, {1100000000, 0}};
	want.commonattr = ATTR_CMN_MODTIME | ATTR_CMN_ACCTIME;
	r = fsetattrlist(sf, &want, times, 2 * sizeof *times, 0);
	printf("the times it was written and read set by fsetattrlist: %s\n", said(r));
	after("so set");
	r = setattrlist(P("sa"), &want, times, 2 * sizeof *times, 0);
	printf("by setattrlist: %s\n", said(r));
	after("so set");
	want.commonattr = ATTR_CMN_ACCTIME;
	r = fsetattrlist(sf, &want, times, sizeof *times, 0);
	printf("the time it was read alone: %s\n", said(r));
	after("so set");
	close(sf);
	unlink(P("sl")), unlink(P("sa"));
	after("both removed");

	// Watchers of some kinds, and one told in short.
	int8_t some[16] = {0}, few[3] = {1, 1, 1};
	some[1] = some[7] = 1;
	int second = watch(some, 16, 100), third = watch(few, 3, 100);
	mkdir(P("f"), 0755);
	h = open(P("f/g"), O_CREAT | O_WRONLY, 0644);
	write(h, "1", 1);
	close(h);
	chmod(P("f/g"), 0600);
	unlink(P("f/g"));
	rmdir(P("f"));
	mkdir(P("mark.end"), 0700), close(open(P("mark.end/x"), O_CREAT | O_WRONLY, 0600)), unlink(P("mark.end/x"));
	told(second, "a watcher of what is removed and of directories made (1 and 7), of a directory and a file in it made, written, its mode set, and both removed", 0);
	told(third, "a watcher with a list of the first three kinds", 0);
	rmdir(P("mark.end"));
	after("and the first watcher");
	close(third);
	ioctl(second, FSEVENTS_WANT_COMPACT_EVENTS);
	mkdir(P("h"), 0750);
	told(second, "one that asked to be told in short, of a directory made", 0);
	rmdir(P("h"));
	told(second, "and removed", 0);
	close(second);
	after("the first watcher");

	// A directory and a file marked as what may be purged when room is short (APFS's own 68th
	// request, which CFNetwork asks of the directory of its cache), by path and by descriptor.
	uint64_t purge = 0x12005;
	mkdir(P("cache"), 0700);
	int cached = open(P("cache/file"), O_CREAT | O_WRONLY, 0644);
	after("a directory and a file in it made");
	r = fsctl(P("cache"), _IOWR('J', 68, uint64_t), &purge, 0);
	printf("the directory marked as what may be purged: %s, and said back %#llx\n", said(r), purge);
	after("so marked");
	purge = 0x12005;
	r = fsctl(P("cache/file"), _IOWR('J', 68, uint64_t), &purge, 0);
	printf("the file marked: %s\n", said(r));
	after("so marked");
	purge = 0x12005;
	r = ffsctl(cached, _IOWR('J', 68, uint64_t), &purge, 0);
	printf("the file marked by its descriptor: %s\n", said(r));
	after("so marked");
	// A directory and a file told never to be kept on the fast part of a disk (HFS's 47th
	// request, which Foundation asks of a directory it makes to replace an item by).
	uint32_t never = 4;
	r = fsctl(P("cache"), _IOWR('h', 47, uint32_t), &never, 0);
	printf("the directory told never to be on the fast part of the disk: %s\n", said(r));
	after("so told");
	r = fsctl(P("cache/file"), _IOWR('h', 47, uint32_t), &never, 0);
	printf("the file told so: %s\n", said(r));
	after("so told");
	// Room set aside for a file before it is written (F_PREALLOCATE, which a copy asks).
	fstore_t room = {F_ALLOCATEALL, F_PEOFPOSMODE, 0, 65536, 0};
	r = fcntl(cached, F_PREALLOCATE, &room);
	printf("room set aside for the file: %s, as much as asked %d\n", said(r), room.fst_bytesalloc >= 65536);
	after("so given room");
	room = (fstore_t){F_ALLOCATECONTIG | F_ALLOCATEALL, F_PEOFPOSMODE, 0, 65536, 0};
	r = fcntl(cached, F_PREALLOCATE, &room);
	printf("more, in one piece: %s\n", said(r));
	after("so given room");
	room = (fstore_t){0, F_PEOFPOSMODE, 0, 0, 0};
	r = fcntl(cached, F_PREALLOCATE, &room);
	printf("none: %s\n", said(r));
	after("so given none");
	write(cached, "x", 1);
	after("and written to");
	// A file's mode and owner set together, with no list of who may do what (fchmod_extended
	// and chmod_extended, which the library's copy of a file's security asks).
	struct { const char *what; int by, uid, gid, mode; } sets[] = {
		{"its mode and owner set together to what they are, by its descriptor", 1, 0, 0, 0100644},
		{"to another mode", 1, 0, 0, 0100600},
		{"to another mode and no owner said", 1, -101, -101, 0100640},
		{"to another owner", 1, 501, 20, 0100640},
		{"to another group alone", 1, -101, 0, 0100640},
		{"by its path, to what they are", 0, 501, 0, 0100640},
		{"by its path, to another mode and owner", 0, 0, 0, 0100644},
		{"by its path, of a mode alone", 0, -101, -101, 0600},
	};
	for (unsigned i = 0; i < sizeof sets / sizeof *sets; i++) {
		r = sets[i].by ? syscall(283, cached, sets[i].uid, sets[i].gid, sets[i].mode, 0) : syscall(282, P("cache/file"), sets[i].uid, sets[i].gid, sets[i].mode, 0);
		struct stat now;
		fstat(cached, &now);
		printf("%s: %s, and it is %o of %d and %d\n", sets[i].what, said(r), now.st_mode, now.st_uid, now.st_gid);
		after("so set");
	}
	// A list of who may do what given a file (which syslogd gives its logs), by its
	// descriptor and by its path, another in its place, and none.
	{
		acl_t one = acl_from_text("!#acl 1\nuser:AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE:nobody:65534:allow:read\n");
		acl_t two = acl_from_text("!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000050:admin:80:allow:read,write\n");
		acl_t none = acl_init(1);
		struct stat now;
		r = one && two && none ? acl_set_fd_np(cached, one, ACL_TYPE_EXTENDED) : -1;
		fstat(cached, &now);
		printf("a list of who may do what given it by its descriptor: %s, and it is %o of %d and %d\n", said(r), now.st_mode, now.st_uid, now.st_gid);
		after("so given");
		r = acl_set_file(P("cache/file"), ACL_TYPE_EXTENDED, two);
		printf("another by its path: %s\n", said(r));
		after("so given");
		r = acl_set_fd_np(cached, two, ACL_TYPE_EXTENDED);
		printf("the same again: %s\n", said(r));
		after("so given");
		r = acl_set_fd_np(cached, none, ACL_TYPE_EXTENDED);
		printf("an empty one: %s\n", said(r));
		after("so given");
		acl_free(one), acl_free(two), acl_free(none);
	}
	// A file's flags set only if they are what the caller thinks (FSIOC_CAS_BSDFLAGS, which a
	// copy asks), by descriptor and by path.
	struct { uint32_t expected, new, actual; } cas;
	struct { const char *what; int by; uint32_t expected, new; } swaps[] = {
		{"its flags set from none to hidden, if none", 1, 0, UF_HIDDEN},
		{"to none if none, which they are not", 1, 0, 0},
		{"to hidden if hidden, which they are", 1, UF_HIDDEN, UF_HIDDEN},
		{"to none if hidden, by its path", 0, UF_HIDDEN, 0},
		{"to none if none", 1, 0, 0},
	};
	for (unsigned i = 0; i < sizeof swaps / sizeof *swaps; i++) {
		cas.expected = swaps[i].expected, cas.new = swaps[i].new, cas.actual = 99;
		r = swaps[i].by ? ffsctl(cached, _IOWR('A', 20, cas), &cas, 0) : fsctl(P("cache/file"), _IOWR('A', 20, cas), &cas, 0);
		struct stat now;
		fstat(cached, &now);
		printf("%s: %s, they were %#x and are %#x\n", swaps[i].what, said(r), cas.actual, now.st_flags);
		after("so set");
	}
	// A file marked to be moved to the fast part of a disk when read (APFS's 44th request, which
	// Spotlight asks of its index files with options 4), by path and by descriptor, and unmarked.
	uint32_t promote = 1;
	r = fsctl(P("cache/file"), _IOW('J', 44, uint32_t), &promote, 4);
	printf("the file marked to be made fast: %s\n", said(r));
	after("so marked");
	r = ffsctl(cached, _IOW('J', 44, uint32_t), &promote, 0);
	printf("again by its descriptor: %s\n", said(r));
	after("so marked");
	promote = 0;
	r = fsctl(P("cache/file"), _IOW('J', 44, uint32_t), &promote, 4);
	printf("unmarked: %s\n", said(r));
	after("so unmarked");
	// A directory's statistics asked, kept from then on, and no longer kept (APFS's 113th
	// request, which Spotlight asks of its index's directories), by path and by descriptor.
	{
		struct { uint32_t version, op; uint64_t flags; uint8_t rest[256]; } stats;
		int d = open(P("cache"), O_RDONLY | O_DIRECTORY);
		struct { const char *what; int by; uint32_t op; } ops[] = {
			{"the directory's statistics asked", 0, 0},
			{"asked by its descriptor", 1, 0},
			{"kept from now on", 0, 1},
			{"no longer kept", 0, 3},
			{"kept, by its descriptor", 1, 1},
			{"no longer kept, by its descriptor", 1, 3},
		};
		for (unsigned i = 0; i < sizeof ops / sizeof *ops; i++) {
			memset(&stats, 0, sizeof stats);
			stats.version = 1, stats.op = ops[i].op;
			r = ops[i].by ? ffsctl(d, _IOWR('J', 113, stats), &stats, 0) : fsctl(P("cache"), _IOWR('J', 113, stats), &stats, 0);
			printf("%s: %s\n", ops[i].what, said(r));
			after(ops[i].op ? "so set" : "so asked");
		}
		close(d);
	}
	// The volume's thresholds of little room left, each set to what it is (as KernelEventAgent
	// sets them at each start): very low, low, near low and desired.
	{
		struct { const char *what; unsigned long get, set; } levels[] = {
			{"very low", _IOR('h', 27, uint32_t), _IOW('h', 20, uint32_t)},
			{"low", _IOR('h', 28, uint32_t), _IOW('h', 21, uint32_t)},
			{"near low", _IOR('J', 18, uint32_t), _IOW('J', 17, uint32_t)},
			{"desired", _IOR('h', 29, uint32_t), _IOW('h', 22, uint32_t)},
		};
		for (unsigned i = 0; i < sizeof levels / sizeof *levels; i++) {
			uint32_t level = 0;
			r = fsctl(P("cache"), levels[i].get, &level, 0);
			printf("the volume's %s room asked: %s", levels[i].what, said(r));
			r = fsctl(P("cache"), levels[i].set, &level, 0);
			printf(", set to what it is: %s\n", said(r));
			after("so set");
		}
	}
	close(cached), unlink(P("cache/file")), rmdir(P("cache"));
	after("both removed");
	// A file given a second name, as a program puts a finished file in place: made under
	// one name, linked, and the first removed. A Mac says of every change to it from then on
	// that it has had several names, and of its last name's removal only the path. (Of a
	// change to a file while it has several names a Mac tells oddly, and ipswrun stops.)
	{
	int h = open(P("t.tmp"), O_CREAT | O_WRONLY, 0644); write(h, "x", 1); close(h);
	after("a file made and written");
	link(P("t.tmp"), P("t"));
	after("linked");
	unlink(P("t.tmp"));
	after("its first name removed");
	h = open(P("t"), O_WRONLY); write(h, "y", 1);
	after("opened and written");
	close(h);
	after("closed");
	chflags(P("t"), UF_HIDDEN);
	after("its flags set");
	setxattr(P("t"), "user.x", "v", 1, 0, 0);
	after("an attribute set");
	removexattr(P("t"), "user.x", 0);
	after("and removed");
	chown(P("t"), 501, 20);
	after("its owner set");
	truncate(P("t"), 0);
	after("made empty");
	struct timeval tv[2] = {{1, 0}, {2, 0}};
	utimes(P("t"), tv);
	after("its times set");
	rename(P("t"), P("u"));
	after("renamed");
	close(open(P("v"), O_CREAT | O_WRONLY, 0644));
	after("another file made");
	rename(P("u"), P("v"));
	after("renamed over it");
	rename(P("v"), P("w"));
	close(open(P("v"), O_CREAT | O_WRONLY, 0644));
	after("renamed away and a plain file made");
	rename(P("v"), P("w"));
	after("the plain file renamed over the once linked one");
	unlink(P("w"));
	after("removed");
	h = open(P("k"), O_CREAT | O_WRONLY, 0644);
	link(P("k"), P("k2")); unlink(P("k2"));
	after("a file made, linked and the second name removed, while open");
	write(h, "z", 1); close(h);
	after("written and closed");
	unlink(P("k"));
	after("removed");
	symlink("nowhere", P("s"));
	int r = link(P("s"), P("s2"));
	printf("a link to a link: %s\n", said(r));
	after("so linked");
	unlink(P("s")); unlink(P("s2"));
	after("both removed");
	mkdir(P("sub"), 0755);
	r = link(P("sub"), P("sub2"));
	printf("a link to a directory: %s\n", said(r));
	r = link(P("none"), P("n2"));
	printf("a link to nothing: %s\n", said(r));
	close(open(P("e"), O_CREAT | O_WRONLY, 0644));
	r = link(P("e"), P("sub"));
	printf("a link where something is: %s\n", said(r));
	after("none of which was made");
	unlink(P("e")), rmdir(P("sub"));
	}
	// A queue that fills.
	int small = watch(all, 16, 4);
	for (int i = 0; i < 6; i++) {
		char name[16];
		snprintf(name, sizeof name, "o%d", i);
		close(open(P(name), O_CREAT | O_WRONLY, 0644));
	}
	told(small, "a watcher with a queue of 4, of six files made (and of what else is made meanwhile, on a Mac)", -1);
	for (int i = 0; i < 6; i++) {
		char name[16];
		snprintf(name, sizeof name, "o%d", i);
		unlink(P(name));
	}
	told(small, "and unlinked", -1);
	close(small);
	lost = 0;
	after("the first watcher");
	printf("which was told of no changes lost: %d\n", lost == 0);
	ioctl(watcher, FSEVENTS_GET_CURRENT_ID, &id);
	printf("the latest change's time is now something: %d\n", id != 0);
	unlink(P("e")), unlink(P("child"));
	rmdir(dir);
	printf("closed: the watcher: %s, the device: %s\n", said(close(watcher)), said(close(device)));
	return 0;
}
