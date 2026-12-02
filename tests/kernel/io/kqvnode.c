// A kqueue watching a file and the directory it is in for their changes (EVFILT_VNODE): what
// each call that changes a file tells the two, what a watch that is not only for what is new
// tells again, one that is for once, one made again for other changes, and one that libdispatch
// keeps. It prints the same natively on a Mac as under ipswrun.
#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/clonefile.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#define ALL (NOTE_DELETE | NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_LINK | NOTE_RENAME | NOTE_REVOKE | NOTE_FUNLOCK)

static char top[512];
static int kq, file, dir, sub, other; // the file watched, its directory, a directory in that, and another descriptor of the file
static const char *names[8];           // of what is watched, by the number each watch was given

static const char *path(const char *name) {
	static char p[4][1024];
	static int i;
	char *s = p[i++ & 3];
	snprintf(s, 1024, "%s/%s", top, name);
	return s;
}

static int watch(int fd, int flags, int fflags, const char *name) {
	struct kevent c;
	int n = 0;
	while (names[n] && strcmp(names[n], name))
		n++;
	names[n] = name;
	EV_SET(&c, fd, EVFILT_VNODE, flags, fflags, 0, (void *)(long)n);
	return kevent(kq, &c, 1, NULL, 0, NULL) < 0 ? errno : 0;
}

static void bits(unsigned f) {
	static const char *bit[] = {"delete", "write", "extend", "attrib", "link", "rename", "revoke", "none", "funlock"};
	int some = 0;
	for (int i = 0; i < 32; i++)
		if (f & 1u << i) {
			if (i < 9)
				printf("%s%s", some ? "+" : "", bit[i]);
			else
				printf("%s%#x", some ? "+" : "", 1u << i);
			some = 1;
		}
}

// told prints what the kqueue has now, in the order of what is watched.
static void told(const char *what) {
	struct kevent e[8];
	struct timespec at_once = {0, 0};
	int n = kevent(kq, NULL, 0, e, 8, &at_once);
	printf("%s:", what);
	if (n <= 0)
		printf(n ? " error %d" : " nothing", errno);
	for (int w = 0; w < 8; w++)
		for (int i = 0; i < n; i++) {
			if ((long)e[i].udata != w)
				continue;
			printf(" %s ", names[w]);
			bits(e[i].fflags);
			if (e[i].filter != EVFILT_VNODE || e[i].data || e[i].flags != (EV_ADD | EV_CLEAR))
				printf(" (filter %d, flags %#x, data %ld)", e[i].filter, e[i].flags, (long)e[i].data);
		}
	printf("\n");
}

// begin makes a directory with a file of ten bytes and a directory in it, and watches all three
// for everything, for what is new.
static void begin(void) {
	mkdir(path("d"), 0755);
	mkdir(path("d/s"), 0755);
	int fd = open(path("d/f"), O_WRONLY | O_CREAT, 0644);
	write(fd, "0123456789", 10);
	close(fd);
	kq = kqueue();
	file = open(path("d/f"), O_RDONLY);
	other = open(path("d/f"), O_RDWR);
	dir = open(path("d"), O_RDONLY);
	sub = open(path("d/s"), O_RDONLY);
	memset(names, 0, sizeof names);
	watch(file, EV_ADD | EV_CLEAR, ALL, "file");
	watch(dir, EV_ADD | EV_CLEAR, ALL, "directory");
	watch(sub, EV_ADD | EV_CLEAR, ALL, "inner");
}

static void end(void) {
	static const char *made[] = {"d/f", "d/g", "d/h", "d/l", "d/p", "d/s/f", "d/s/t", "d/t/f", "e/f", "e/s"};
	close(file), close(other), close(dir), close(sub), close(kq);
	for (unsigned i = 0; i < sizeof made / sizeof *made; i++)
		unlink(path(made[i]));
	rmdir(path("d/s/t")), rmdir(path("e/s")), rmdir(path("d/s")), rmdir(path("d/t")), rmdir(path("d/u")), rmdir(path("e")), rmdir(path("d"));
}

static void in_child(void (*change)(void)) {
	pid_t pid = fork();
	if (pid == 0) {
		change();
		_exit(0);
	}
	int status;
	waitpid(pid, &status, 0);
}

static void child_writes(void) {
	int fd = open(path("d/f"), O_WRONLY | O_APPEND);
	write(fd, "abc", 3);
	close(fd);
}

static void child_writes_later(void) {
	usleep(200000);
	child_writes();
}

static void child_renames(void) { rename(path("d/f"), path("d/g")); }

static void changes(void) {
	struct iovec v[2] = {{"ab", 2}, {"cd", 2}};
	struct timeval times[2] = {{1000000000, 0}, {1000000000, 0}};
	char buf[16];
	int fd;

	begin();
	told("a file, its directory and a directory in that, watched for everything new, at first");
	read(file, buf, 4);
	told("4 bytes read");
	pwrite(other, "abc", 3, 0);
	told("3 bytes written over its first");
	pwrite(other, "abc", 3, 0);
	told("the same again");
	pwrite(other, "abc", 3, 9);
	told("3 written over its last, 2 more than it had");
	pwrite(other, "abc", 3, 100);
	told("3 written far after its end");
	write(other, "", 0);
	told("a write of nothing");
	lseek(other, 0, SEEK_SET);
	writev(other, v, 2);
	told("4 written from two places");
	fd = open(path("d/f"), O_WRONLY | O_APPEND);
	told("opened once more, to add to it");
	write(fd, "xyz", 3);
	told("3 added at its end");
	fsync(fd);
	told("made sure of (fsync)");
	close(fd);
	told("that descriptor closed");
	in_child(child_writes);
	told("3 added by another process");
	end();

	begin();
	ftruncate(other, 4);
	told("cut to 4 bytes (ftruncate)");
	ftruncate(other, 4);
	told("to 4 again");
	ftruncate(other, 40);
	told("made 40 long");
	truncate(path("d/f"), 2);
	told("cut to 2 by its name (truncate)");
	truncate(path("d/f"), 20);
	told("made 20 long by its name");
	close(open(path("d/f"), O_WRONLY | O_TRUNC));
	told("emptied by an open (O_TRUNC)");
	close(open(path("d/f"), O_WRONLY | O_TRUNC));
	told("emptied again, being empty");
	truncate(path("d/f"), 20);
	told("made 20 long by its name, again");
	close(open(path("d/f"), O_RDONLY | O_TRUNC));
	told("emptied by an open only to read (O_RDONLY|O_TRUNC)");
	close(open(path("d/f"), O_RDONLY | O_TRUNC));
	told("emptied again only to read, being empty");
	close(open(path("d/f"), O_WRONLY | O_CREAT, 0644));
	told("opened to be made, being there");
	end();

	begin();
	chmod(path("d/f"), 0600);
	told("its mode changed (chmod)");
	chmod(path("d/f"), 0600);
	told("to the same again");
	fchmod(other, 0640);
	told("by a descriptor (fchmod)");
	chown(path("d/f"), getuid(), getgid());
	told("given to its owner (chown)");
	fchown(other, -1, -1);
	told("given to nobody else (fchown of -1)");
	utimes(path("d/f"), times);
	told("its times set (utimes)");
	futimes(other, times);
	told("by a descriptor (futimes)");
	chflags(path("d/f"), UF_NODUMP);
	told("a flag set (chflags)");
	fchflags(other, 0);
	told("and cleared (fchflags)");
	struct timespec moments[2] = {{1000000000, 0}, {1000000000, 0}};
	futimens(other, moments);
	told("to the billionth of a second (futimens)");
	utimensat(AT_FDCWD, path("d/f"), moments, 0);
	told("and by its name (utimensat)");
	setxattr(path("d/f"), "user.kqvnode", "v", 1, 0, 0);
	told("an attribute given (setxattr)");
	fsetxattr(other, "user.kqvnode", "w", 1, 0, 0);
	told("and changed (fsetxattr)");
	removexattr(path("d/f"), "user.kqvnode", 0);
	told("and removed (removexattr)");
	chmod(path("d"), 0700);
	told("the directory's mode changed");
	utimes(path("d/s"), times);
	told("the inner directory's times set");
	end();

	begin();
	link(path("d/f"), path("d/l"));
	told("a second name in the directory (link)");
	unlink(path("d/l"));
	told("the second name removed");
	link(path("d/f"), path("d/s/f"));
	told("a second name in the inner directory");
	unlink(path("d/f"));
	told("its first name removed");
	unlink(path("d/s/f"));
	told("its last name removed, it being open");
	fchmod(other, 0600);
	told("its mode changed, it having no name");
	pwrite(other, "abc", 3, 0);
	told("and written");
	end();

	begin();
	rename(path("d/f"), path("d/g"));
	told("renamed in its directory");
	pwrite(other, "abcdefghijkl", 12, 0);
	told("written under its new name, 2 more than it had");
	rename(path("d/g"), path("d/s/f"));
	told("renamed into the inner directory");
	rename(path("d/s/f"), path("d/s/f"));
	told("renamed to itself");
	end();

	begin();
	close(open(path("d/h"), O_WRONLY | O_CREAT, 0644));
	told("another file made in the directory");
	rename(path("d/h"), path("d/f"));
	told("the other renamed over it");
	close(open(path("d/h"), O_WRONLY | O_CREAT, 0644));
	rename(path("d/h"), path("d/s/t"));
	told("another made and renamed into the inner directory");
	end();

	begin();
	in_child(child_renames);
	told("renamed by another process");
	fd = open(path("d/h"), O_WRONLY | O_CREAT, 0644);
	watch(fd, EV_ADD | EV_CLEAR, ALL, "another");
	told("another made and watched");
	renamex_np(path("d/g"), path("d/h"), RENAME_SWAP);
	told("the two each renamed for the other (RENAME_SWAP)");
	close(fd);
	renamex_np(path("d/g"), path("d/s/t"), RENAME_EXCL);
	told("the other renamed only if nothing is there (RENAME_EXCL)");
	end();

	begin();
	mkdir(path("d/t"), 0755);
	told("a directory made in the directory");
	symlink("f", path("d/l"));
	told("a link by name made");
	mkfifo(path("d/p"), 0644);
	told("a named pipe made");
	close(open(path("d/t/f"), O_WRONLY | O_CREAT, 0644));
	told("a file made in the new directory");
	rename(path("d/t"), path("d/u"));
	told("the new directory renamed");
	unlink(path("d/u/f"));
	rmdir(path("d/u"));
	told("its file removed, and it (rmdir)");
	unlink(path("d/l"));
	told("the link removed");
	close(open(path("d/s/f"), O_WRONLY | O_CREAT, 0644));
	told("a file made in the inner directory");
	mkdir(path("d/s/t"), 0755);
	told("a directory made in the inner directory");
	mkdir(path("e"), 0755);
	rename(path("d/s"), path("e/s"));
	told("the inner directory renamed out of the directory");
	rename(path("e/s"), path("d/s"));
	told("and back");
	unlink(path("d/s/f"));
	told("the file in the inner directory removed");
	rmdir(path("d/s/t"));
	told("the directory in it removed");
	rmdir(path("d/s"));
	told("the inner directory removed");
	end();

	begin();
	char *m = mmap(NULL, 10, PROT_READ, MAP_PRIVATE, file, 0);
	told("mapped to be read, for the process alone");
	munmap(m, 10);
	m = mmap(NULL, 10, PROT_READ, MAP_SHARED, file, 0);
	told("mapped to be read, shared");
	munmap(m, 10);
	m = mmap(NULL, 10, PROT_READ | PROT_WRITE, MAP_PRIVATE, other, 0);
	m[0] = 'P';
	told("mapped to be written for the process alone, and written");
	munmap(m, 10);
	// Mapped to be shared and written, it is told that too, and when what was written through
	// the mapping is written out (msync) that it was written: which the emulator stops at.
	end();

	begin();
	clonefile(path("d/f"), path("d/g"), 0);
	told("a copy that shares its content made beside it (clonefile)");
	flock(other, LOCK_EX);
	told("locked whole (flock)");
	flock(other, LOCK_UN);
	told("unlocked");
	flock(other, LOCK_UN);
	told("unlocked again");
	struct flock part = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 4};
	fcntl(other, F_OFD_SETLK, &part);
	told("a part of it locked for the open file (F_OFD_SETLK)");
	part.l_type = F_UNLCK;
	fcntl(other, F_OFD_SETLK, &part);
	told("and unlocked");
	part.l_type = F_WRLCK;
	fcntl(other, F_SETLK, &part);
	part.l_type = F_UNLCK;
	fcntl(other, F_SETLK, &part);
	told("a part of it locked for the process (F_SETLK) and unlocked");
	struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_MODTIME};
	struct timespec when = {1000000000, 0};
	setattrlist(path("d/f"), &list, &when, sizeof when, 0);
	told("when it was written set (setattrlist)");
	struct sockaddr_un name = {.sun_family = AF_UNIX};
	char was[1024];
	getcwd(was, sizeof was);
	chdir(path("d"));
	strcpy(name.sun_path, "p");
	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	bind(fd, (struct sockaddr *)&name, sizeof name);
	told("a socket named in the directory (bind)");
	close(fd);
	chdir(was);
	fd = open(path("d/f"), O_RDONLY);
	flock(fd, LOCK_EX);
	flock(fd, LOCK_UN);
	told("locked whole and unlocked by another descriptor");
	close(fd);
	told("which is closed");
	fd = open(path("d/f"), O_RDWR);
	part.l_type = F_WRLCK;
	fcntl(fd, F_OFD_SETLK, &part);
	close(fd);
	told("a part locked for another open file, which is closed");
	flock(other, LOCK_SH);
	close(other);
	other = -1;
	told("locked and the descriptor closed");
	fd = dup(file);
	close(file);
	told("the watched descriptor closed, a duplicate of it kept");
	chmod(path("d/f"), 0600);
	told("its mode changed after that");
	file = fd;
	dup2(file, dir);
	close(open(path("d/h"), O_WRONLY | O_CREAT, 0644));
	told("another descriptor put in the place of the directory's (dup2), and a file made in the directory");
	end();
}

// kinds is what a watch tells that is not only for what is new, is for once, or is made again.
static void kinds(void) {
	int v[2];

	begin();
	close(kq);
	kq = kqueue();
	memset(names, 0, sizeof names);
	printf("a watch for all that happens, new or not: %d\n", watch(file, EV_ADD, ALL, "file"));
	pwrite(other, "abc", 3, 0);
	told("written");
	told("asked again");
	chmod(path("d/f"), 0600);
	told("its mode changed");
	printf("the watch made again for its removal and its mode only: %d\n", watch(file, EV_ADD, NOTE_DELETE | NOTE_ATTRIB, "file"));
	told("then");
	pwrite(other, "abc", 3, 0);
	rename(path("d/f"), path("d/g"));
	told("written and renamed");
	printf("made again, for what is new: %d\n", watch(file, EV_ADD | EV_CLEAR, NOTE_DELETE | NOTE_ATTRIB, "file"));
	told("then");
	told("asked again");
	chmod(path("d/g"), 0644);
	told("its mode changed");
	told("asked again");
	unlink(path("d/g"));
	told("removed");
	end();

	begin();
	close(kq);
	kq = kqueue();
	memset(names, 0, sizeof names);
	printf("a watch for once (EV_ONESHOT), for a write: %d\n", watch(file, EV_ADD | EV_ONESHOT, NOTE_WRITE, "file"));
	chmod(path("d/f"), 0600);
	told("its mode changed");
	pwrite(other, "abc", 3, 0);
	told("written");
	pwrite(other, "abc", 3, 0);
	told("written again");
	printf("the watch removed, being gone: %d\n", watch(file, EV_DELETE, 0, "file"));
	printf("a watch that is off after each time (EV_DISPATCH), for what is new: %d\n", watch(file, EV_ADD | EV_CLEAR | EV_DISPATCH, ALL, "file"));
	pwrite(other, "abc", 3, 0);
	told("written");
	chmod(path("d/f"), 0644);
	told("its mode changed");
	printf("turned on again: %d\n", watch(file, EV_ENABLE, 0, "file"));
	told("then");
	printf("turned off: %d\n", watch(file, EV_DISABLE, 0, "file"));
	pwrite(other, "abc", 3, 20);
	told("written, 13 more than it had");
	printf("turned on: %d\n", watch(file, EV_ENABLE, 0, "file"));
	told("then");
	printf("a watch for nothing: %d\n", watch(dir, EV_ADD | EV_CLEAR, 0, "directory"));
	close(open(path("d/g"), O_WRONLY | O_CREAT, 0644));
	told("a file made in it");
	printf("two watches of one file, by two descriptors: %d\n", watch(other, EV_ADD | EV_CLEAR, NOTE_ATTRIB | NOTE_WRITE, "other"));
	chmod(path("d/f"), 0600);
	told("its mode changed");
	end();

	begin();
	close(kq);
	kq = kqueue();
	memset(names, 0, sizeof names);
	watch(file, EV_ADD | EV_CLEAR, NOTE_WRITE, "file for a write");
	watch(other, EV_ADD | EV_CLEAR, NOTE_EXTEND, "file for growing");
	watch(dir, EV_ADD | EV_CLEAR, NOTE_LINK, "directory for its links");
	pwrite(other, "abc", 3, 20);
	told("each watched for one thing: the file written, 13 more than it had");
	watch(file, EV_ADD | EV_CLEAR, NOTE_ATTRIB, "file for what is said of it");
	ftruncate(other, 40);
	told("the file watched for what is said of it and for growing, and made 40 long");
	watch(file, EV_ADD | EV_CLEAR, NOTE_LINK, "file for its links");
	mkdir(path("d/t"), 0755);
	told("the file watched for its links, and a directory made in the directory");
	close(open(path("d/h"), O_WRONLY | O_CREAT, 0644));
	told("a file made in the directory");
	unlink(path("d/f"));
	told("the file removed");
	end();

	begin();
	pid_t pid = fork();
	if (pid == 0) {
		child_writes_later();
		_exit(0);
	}
	struct kevent e;
	struct timespec long_enough = {20, 0};
	int n = kevent(kq, NULL, 0, &e, 1, &long_enough);
	printf("a wait for what another process does to the file in a fifth of a second: %d, ", n);
	bits(n == 1 ? e.fflags : 0);
	printf("\n");
	waitpid(pid, &n, 0);
	end();

	int null = open("/dev/null", O_RDWR), usr = open("/usr/lib", O_RDONLY), dyld = open("/usr/lib/dyld", O_RDONLY);
	kq = kqueue();
	memset(names, 0, sizeof names);
	printf("a watch of /dev/null: %d; of /usr/lib: %d; of /usr/lib/dyld: %d\n", watch(null, EV_ADD | EV_CLEAR, ALL, "/dev/null"), watch(usr, EV_ADD | EV_CLEAR, ALL, "/usr/lib"), watch(dyld, EV_ADD | EV_CLEAR, ALL, "dyld"));
	write(null, "abc", 3);
	told("3 bytes written to /dev/null");
	close(null), close(usr), close(dyld);
	pipe(v);
	printf("a watch of what is no descriptor: %d; of a pipe: %d", watch(99, EV_ADD, ALL, "none"), watch(v[0], EV_ADD, ALL, "pipe"));
	close(v[0]), close(v[1]);
	socketpair(AF_UNIX, SOCK_STREAM, 0, v);
	printf("; of a socket: %d; of a kqueue: %d\n", watch(v[0], EV_ADD, ALL, "socket"), watch(kq, EV_ADD, ALL, "kqueue"));
	close(v[0]), close(v[1]), close(kq);
}

// A source of libdispatch's, which keeps its watch in a kqueue of the process's work queue.
static void dispatched(void) {
	begin();
	dispatch_queue_t q = dispatch_queue_create("kqvnode", DISPATCH_QUEUE_SERIAL);
	dispatch_semaphore_t happened = dispatch_semaphore_create(0), cancelled = dispatch_semaphore_create(0);
	dispatch_source_t s = dispatch_source_create(DISPATCH_SOURCE_TYPE_VNODE, (uintptr_t)file, DISPATCH_VNODE_WRITE | DISPATCH_VNODE_EXTEND | DISPATCH_VNODE_ATTRIB | DISPATCH_VNODE_RENAME | DISPATCH_VNODE_DELETE, q);
	static unsigned long data;
	dispatch_source_set_event_handler(s, ^{
		data = dispatch_source_get_data(s);
		dispatch_semaphore_signal(happened);
	});
	dispatch_source_set_cancel_handler(s, ^{
		dispatch_semaphore_signal(cancelled);
	});
	dispatch_activate(s);
	dispatch_sync(q, ^{
	}); // the watch is made by then
	static const char *what[] = {"written, 2 more than it had", "its mode changed", "renamed", "removed"};
	for (int i = 0; i < 4; i++) {
		switch (i) {
		case 0:
			pwrite(other, "abcdefghijkl", 12, 0);
			break;
		case 1:
			chmod(path("d/f"), 0600);
			break;
		case 2:
			rename(path("d/f"), path("d/g"));
			break;
		case 3:
			unlink(path("d/g"));
			break;
		}
		long late = dispatch_semaphore_wait(happened, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));
		printf("a source of libdispatch's for the file, %s: ", what[i]);
		if (late)
			printf("nothing");
		else
			bits((unsigned)data);
		printf("\n");
	}
	dispatch_source_cancel(s);
	printf("the source cancelled: %s\n", dispatch_semaphore_wait(cancelled, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) ? "not told" : "told");
	end();
}

int main(void) {
	const char *tmp = getenv("TMPDIR");
	snprintf(top, sizeof top, "%s/kqvnode.XXXXXX", tmp && *tmp ? tmp : "/tmp");
	if (!mkdtemp(top)) {
		printf("no directory to work in: %d\n", errno);
		return 1;
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	changes();
	kinds();
	dispatched();
	rmdir(top);
	return 0;
}
