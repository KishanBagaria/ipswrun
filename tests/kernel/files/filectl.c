// What daemons ask of the files they keep, besides their bytes: a file's class of protection
// (F_GETPROTECTIONCLASS, F_SETPROTECTIONCLASS, open_dprotected_np and openat_dprotected_np), that
// one writer writes it (F_SINGLE_WRITER), a lock on part of it waited for only so long
// (F_OFD_SETLKWTIMEOUT), and of the file system it is on the volume's UUID and its flags set
// only if they are as expected (fsctl and ffsctl). Of files and directories in the temporary
// folder and the home, a file of the system volume, a device, a pipe, a socket and no
// descriptor at all. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
int fsctl(const char *, unsigned long, void *, unsigned int);
int ffsctl(int, unsigned long, void *, unsigned int);
int open_dprotected_np(const char *, int, int, int, ...);
int openat_dprotected_np(int, const char *, int, int, int, ...) __attribute__((weak_import));
int clonefile(const char *, const char *, uint32_t);
int getattrlist(const char *, void *, void *, size_t, unsigned int);
#define GETCLASS 63        // F_GETPROTECTIONCLASS
#define SETCLASS 64        // F_SETPROTECTIONCLASS
#define SINGLE_WRITER 76   // F_SINGLE_WRITER
#define LOCK_TIMED 93      // F_OFD_SETLKWTIMEOUT
#define OFD_SETLK 90       // F_OFD_SETLK
#define OFD_GETLK 92       // F_OFD_GETLK
#define VOLUME_UUID 0x40104a60UL // _IOR('J', 96, 16 bytes), APFS's own
#define CAS_FLAGS 0xc00c4114UL   // FSIOC_CAS_BSDFLAGS
#define SYSFILE "/System/Library/CoreServices/SystemVersion.plist"
#define SYSDIR "/System/Library/CoreServices"
static const char *en(int e) {
	static char b[8][32]; static int i; char *s = b[i++ & 7];
	switch (e) {
	case 0: return "0"; case EPERM: return "EPERM"; case ENOENT: return "ENOENT"; case EBADF: return "EBADF"; case EINVAL: return "EINVAL"; case ENOTTY: return "ENOTTY";
	case ENOTSUP: return "ENOTSUP"; case EACCES: return "EACCES"; case EFAULT: return "EFAULT"; case ENOTDIR: return "ENOTDIR"; case EEXIST: return "EEXIST"; case EBUSY: return "EBUSY";
	case EAGAIN: return "EAGAIN"; case ETIMEDOUT: return "ETIMEDOUT"; case EINTR: return "EINTR"; case EROFS: return "EROFS"; case ENOSYS: return "ENOSYS";
	}
	snprintf(s, 32, "errno %d", e); return s;
}
// r is what a call answered: a number, or the error's name.
static const char *r(long v) { static char b[8][32]; static int i; char *s = b[i++ & 7]; if (v == -1) return en(errno); snprintf(s, 32, "%ld", v); return s; }
static const char *got(int f) { if (f < 0) return en(errno); return "opened"; }
static const char *class_of(const char *p) { int f = open(p, O_RDONLY); if (f < 0) return en(errno); const char *s = r(fcntl(f, GETCLASS)); close(f); return s; }
static const char *is(const char *p) { struct stat s; return lstat(p, &s) ? "not there" : "there"; }
static unsigned flags_of(const char *p) { struct stat s; return lstat(p, &s) ? ~0u : s.st_flags; }
static void on_alarm(int s) { (void)s; }
static double now(void) { struct timeval tv; gettimeofday(&tv, 0); return tv.tv_sec + tv.tv_usec / 1e6; }
struct timed { struct flock fl; struct timespec ts; };
static int held;
static void *unlocker(void *x) { usleep(100000); struct flock fl = {0, 0, 0, F_UNLCK, SEEK_SET}; fcntl(held, OFD_SETLK, &fl); return x; }
struct one { const char *name; int fd; };
static struct one all[16]; static int count;
static void add(const char *n, int fd) { all[count].name = n; all[count++].fd = fd; }

int main(void) {
	setvbuf(stdout, 0, _IONBF, 0);
	char base[PATH_MAX], real[PATH_MAX], hbase[PATH_MAX], hfile[PATH_MAX]; const char *t = getenv("TMPDIR"), *h = getenv("HOME");
	snprintf(base, sizeof base, "%s/fc.XXXXXX", t && *t ? t : "/tmp"); if (!mkdtemp(base)) { perror("mkdtemp"); return 1; }
	realpath(base, real); chdir(real);
	snprintf(hbase, sizeof hbase, "%s/fc.XXXXXX", h); if (!mkdtemp(hbase)) { perror("mkdtemp in the home"); return 1; }
	snprintf(hfile, sizeof hfile, "%s/f", hbase);
	printf("the home's class: %s; a new directory's in it: %s\n", class_of(h), class_of(hbase));
	// The folder all of this is in has no class to hand down, wherever it is.
	{ int d = open(".", O_RDONLY); printf("the folder this is in given class 0: %s, and has %s\n", r(fcntl(d, SETCLASS, 0)), r(fcntl(d, GETCLASS))); close(d); }
	mkdir("d", 0700);
	int p[2], sv[2]; pipe(p); socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
	add("a file open to read and write", open("f", O_RDWR | O_CREAT, 0600));
	add("the file open to read", open("f", O_RDONLY));
	add("the file open to write", open("f", O_WRONLY));
	{ int f = open("ro", O_RDWR | O_CREAT, 0400); close(f); add("a file that may not be written, open to read", open("ro", O_RDONLY)); }
	add("a file in the home", open(hfile, O_RDWR | O_CREAT, 0600));
	add("a directory", open("d", O_RDONLY));
	add("a pipe", p[0]); add("a socket", sv[0]); add("no descriptor", 99);
	add("/dev/null", open("/dev/null", O_RDWR));
	add("a file of the system volume", open(SYSFILE, O_RDONLY));
	add("a directory of the system volume", open(SYSDIR, O_RDONLY));

	printf("\nF_GETPROTECTIONCLASS\n");
	for (int i = 0; i < count; i++) printf("  %s: %s\n", all[i].name, r(fcntl(all[i].fd, GETCLASS)));

	printf("\nF_SETPROTECTIONCLASS, and the class after\n");
	static const int to[] = {-1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 100};
	for (int i = 0; i < count; i++) {
		printf("  %s:", all[i].name);
		for (unsigned c = 0; c < sizeof to / sizeof *to; c++) { printf(" %d %s", to[c], r(fcntl(all[i].fd, SETCLASS, to[c]))); printf(" (%s)", r(fcntl(all[i].fd, GETCLASS))); }
		printf("\n");
	}
	static const int from[] = {1, 2, 3, 6};
	for (int i = 0; i < 4; i++) {
		printf("  a file made with class %d:", from[i]);
		for (unsigned c = 0; c < sizeof to / sizeof *to; c++) { char n[32]; snprintf(n, sizeof n, "t%d_%u", i, c); int f = open_dprotected_np(n, O_RDWR | O_CREAT, from[i], 0, 0600); printf(" %d %s", to[c], r(fcntl(f, SETCLASS, to[c]))); printf(" (%s)", r(fcntl(f, GETCLASS))); close(f); }
		printf("\n");
	}
	for (int i = 0; i < 4; i++) {
		printf("  a directory of class %d:", i);
		for (unsigned c = 0; c < sizeof to / sizeof *to; c++) { char n[32]; snprintf(n, sizeof n, "dt%d_%u", i, c); mkdir(n, 0700); int f = open(n, O_RDONLY); fcntl(f, SETCLASS, i); printf(" %d %s", to[c], r(fcntl(f, SETCLASS, to[c]))); printf(" (%s)", r(fcntl(f, GETCLASS))); close(f); }
		printf("\n");
	}

	printf("\nwhat a directory's class hands down\n");
	for (int c = 0; c <= 3; c++) {
		char n[64], a[96], b[96]; snprintf(n, sizeof n, "in%d", c); mkdir(n, 0700); int d = open(n, O_RDONLY); fcntl(d, SETCLASS, c);
		printf("  in a directory of class %d:", c);
		int f = openat(d, "f", O_RDWR | O_CREAT, 0600); printf(" a file %s", r(fcntl(f, GETCLASS))); close(f);
		mkdirat(d, "d", 0700); f = openat(d, "d", O_RDONLY); printf(", a directory %s", r(fcntl(f, GETCLASS))); close(f);
		static const int with[] = {-1, 1, 2, 3, 4, 6};
		for (int k = 0; k < 6; k++) { snprintf(a, sizeof a, "%s/o%d", n, k); f = open_dprotected_np(a, O_RDWR | O_CREAT, with[k], 0, 0600); printf(", a file made with %d %s", with[k], f < 0 ? en(errno) : r(fcntl(f, GETCLASS))); if (f >= 0) close(f); }
		f = openat(d, "f", O_RDWR); fcntl(f, SETCLASS, 1); close(f);
		snprintf(a, sizeof a, "%s/f", n); snprintf(b, sizeof b, "%s/clone", n); printf("; its file given 1 and cloned: %s, the clone %s", r(clonefile(a, b, 0)), class_of(b));
		snprintf(b, sizeof b, "moved%d", c); rename(a, b); printf(", moved out %s", class_of(b));
		snprintf(a, sizeof a, "%s/back", n); f = open("plain", O_RDWR | O_CREAT, 0600); close(f); rename("plain", a); printf("; a file of class 3 moved in %s", class_of(a));
		f = open("plain", O_RDWR | O_CREAT, 0600); close(f); snprintf(a, sizeof a, "%s/cl", n); printf(", cloned in: %s %s\n", r(clonefile("plain", a, 0)), class_of(a)); unlink("plain");
		close(d);
	}

	printf("\nopen_dprotected_np\n");
	static const int classes[] = {-2, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 100, 259};
	for (unsigned k = 0; k < sizeof classes / sizeof *classes; k++) {
		char n[32]; snprintf(n, sizeof n, "c%u", k); int f = open_dprotected_np(n, O_RDWR | O_CREAT | O_EXCL, classes[k], 0, 0644);
		printf("  a file made with class %d: %s, and is %s", classes[k], got(f), is(n));
		if (f >= 0) { struct stat st; fstat(f, &st); printf(", class %s mode %o", r(fcntl(f, GETCLASS)), st.st_mode & 07777); close(f); }
		printf("\n");
	}
	{ int f = open_dprotected_np("c4", O_RDWR, 1, 0); printf("  a file of class 2 opened with 1: %s", got(f)); if (f >= 0) { printf(", class %s", r(fcntl(f, GETCLASS))); close(f); } printf("\n"); }
	printf("  the file opened to be made if it is not there, with each class:");
	for (unsigned k = 0; k < sizeof classes / sizeof *classes; k++) { int f = open_dprotected_np("c4", O_RDWR | O_CREAT, classes[k], 0, 0600); printf(" %d %s", classes[k], got(f)); if (f >= 0) { printf(" (%s)", r(fcntl(f, GETCLASS))); close(f); } }
	printf("\n");
	printf("  made only if it is not there: %s; of nothing: %s; in no directory, class 0: %s; a directory: ", got(open_dprotected_np("c4", O_RDWR | O_CREAT | O_EXCL, 1, 0, 0600)), got(open_dprotected_np("nothing", O_RDWR, 1, 0)), got(open_dprotected_np("nowhere/x", O_RDWR | O_CREAT, 0, 0, 0600)));
	{ int f = open_dprotected_np("d", O_RDONLY, 1, 0); printf("%s", got(f)); if (f >= 0) close(f); f = open_dprotected_np(SYSFILE, O_RDONLY, 1, 0); printf("; a file of the system volume: %s", got(f)); if (f >= 0) { printf(", class %s", r(fcntl(f, GETCLASS))); close(f); } printf("\n"); }
	// The flags that go with the class: 1 for the bytes as they are kept encrypted, 2 for them
	// as they are kept and not decrypted, 4 to authenticate the file.
	printf("  flag 1, to read and write: %s; to write: %s; of nothing: %s\n", got(open_dprotected_np("c4", O_RDWR, 0, 1)), got(open_dprotected_np("c4", O_WRONLY, 0, 1)), got(open_dprotected_np("nothing", O_RDONLY, 0, 1)));
	printf("  flag 2, to read: %s; to read and write: %s; of nothing: %s; a directory: %s; a file of the system volume: %s; flags 3: %s\n", got(open_dprotected_np("c4", O_RDONLY, 0, 2)), got(open_dprotected_np("c4", O_RDWR, 0, 2)), got(open_dprotected_np("nothing", O_RDONLY, 0, 2)), got(open_dprotected_np("d", O_RDONLY, 0, 2)), got(open_dprotected_np(SYSFILE, O_RDONLY, 0, 2)), got(open_dprotected_np("c4", O_RDONLY, 0, 3)));
	printf("  flag 4, to read: %s; to read and write: %s; of nothing: %s; a file to be made: %s, and is %s; flags 5: %s; 6: %s\n", got(open_dprotected_np("c4", O_RDONLY, 0, 4)), got(open_dprotected_np("c4", O_RDWR, 0, 4)), got(open_dprotected_np("nothing", O_RDONLY, 0, 4)), got(open_dprotected_np("auth", O_RDONLY | O_CREAT, 3, 4, 0600)), is("auth"), got(open_dprotected_np("c4", O_RDONLY, 0, 5)), got(open_dprotected_np("c4", O_RDONLY, 0, 6)));
	{ int n = 0; for (unsigned dp = 8; dp; dp <<= 1) { int f = open_dprotected_np("c4", O_RDWR, 0, dp); if (f >= 0) { char b[8]; n += write(f, "hello", 5) == 5 && pread(f, b, 5, 0) == 5 && !memcmp(b, "hello", 5); close(f); } } printf("  each of the 29 other flags by itself opens the file as if it were not given: %d\n", n); }

	printf("\nopenat_dprotected_np\n");
	if (!openat_dprotected_np) printf("  is not in this release's library\n");
	else {
		int d = open("d", O_RDONLY), ff = open("f", O_RDONLY); char whole[PATH_MAX]; snprintf(whole, sizeof whole, "%s/whole", real);
		{ int f = openat_dprotected_np(d, "at4", O_RDWR | O_CREAT | O_EXCL, 4, 0, 0666); printf("  in a directory, class 4 and mode 666: %s", got(f)); if (f >= 0) { struct stat st; fstat(f, &st); printf(", class %s mode %o, and d/at4 is %s", r(fcntl(f, GETCLASS)), st.st_mode & 07777, is("d/at4")); close(f); } printf("\n"); }
		{ int f = openat_dprotected_np(AT_FDCWD, "atcwd", O_RDWR | O_CREAT | O_EXCL, 1, 0, 0600); printf("  in the working directory, class 1: %s", got(f)); if (f >= 0) { printf(", class %s", r(fcntl(f, GETCLASS))); close(f); } printf("\n"); }
		printf("  class 0: %s; class 7: %s; from no descriptor: %s; from a file's: %s; a whole path from no descriptor: %s\n", got(openat_dprotected_np(d, "x0", O_RDWR | O_CREAT, 0, 0, 0600)), got(openat_dprotected_np(d, "x7", O_RDWR | O_CREAT, 7, 0, 0600)), got(openat_dprotected_np(99, "x", O_RDWR | O_CREAT, 1, 0, 0600)), got(openat_dprotected_np(ff, "x", O_RDWR | O_CREAT, 1, 0, 0600)), got(openat_dprotected_np(99, whole, O_RDWR | O_CREAT, 1, 0, 0600)));
		printf("  flag 4 with a file to authenticate by: %s; with none: %s; with no descriptor: %s; of nothing: %s; to read and write: %s; of a file to be made: %s\n", got(openat_dprotected_np(d, "at4", O_RDONLY, 0, 4, 0, ff)), got(openat_dprotected_np(d, "at4", O_RDONLY, 0, 4, 0, -1)), got(openat_dprotected_np(d, "at4", O_RDONLY, 0, 4, 0, 99)), got(openat_dprotected_np(d, "nothing", O_RDONLY, 0, 4, 0, ff)), got(openat_dprotected_np(d, "at4", O_RDWR, 0, 4, 0, ff)), got(openat_dprotected_np(d, "made", O_RDONLY | O_CREAT, 3, 4, 0600, ff)));
		printf("  flag 2, to read: %s; to read and write: %s; flag 1 to read and write: %s\n", got(openat_dprotected_np(d, "at4", O_RDONLY, 0, 2, 0)), got(openat_dprotected_np(d, "at4", O_RDWR, 0, 2, 0)), got(openat_dprotected_np(d, "at4", O_RDWR, 0, 1, 0)));
	}

	printf("\nF_SINGLE_WRITER, and what F_GETFL says before, with it and without it again\n");
	for (int i = 0; i < count; i++) { printf("  %s: %s,", all[i].name, r(fcntl(all[i].fd, F_GETFL))); printf(" 1 %s (%s),", r(fcntl(all[i].fd, SINGLE_WRITER, 1)), r(fcntl(all[i].fd, F_GETFL))); printf(" 0 %s (%s)\n", r(fcntl(all[i].fd, SINGLE_WRITER, 0)), r(fcntl(all[i].fd, F_GETFL))); }

	printf("\nF_OFD_SETLKWTIMEOUT: a lock to read, to write, none, and of kinds 0 and 7; then with nowhere to read it from\n");
	{ struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = on_alarm; sigaction(SIGALRM, &sa, 0); }
	for (int i = 0; i < count; i++) {
		if (!strcmp(all[i].name, "/dev/null") || strstr(all[i].name, "system volume")) continue; // a lock on those is not kept here
		printf("  %s:", all[i].name);
		static const short kinds[] = {F_RDLCK, F_WRLCK, F_UNLCK, 0, 7};
		for (int k = 0; k < 5; k++) { struct timed a = {{0, 10, 0, kinds[k], SEEK_SET}, {1, 0}}; printf(" %s", r(fcntl(all[i].fd, LOCK_TIMED, &a))); }
		struct timed u = {{0, 0, 0, F_UNLCK, SEEK_SET}, {1, 0}}; fcntl(all[i].fd, LOCK_TIMED, &u);
		printf("; %s\n", r(fcntl(all[i].fd, LOCK_TIMED, 0)));
	}
	int a = open("f", O_RDWR), b = open("f", O_RDWR); held = a;
	struct timed la = {{0, 10, 0, F_WRLCK, SEEK_SET}, {1, 0}};
	printf("  one open of a file locks its first ten bytes: %s; another then asks for them\n", r(fcntl(a, LOCK_TIMED, &la)));
	static const struct { const char *name; long s, ns; int signal; double least, most; } waits[] = {{"0.2 s", 0, 200000000, 3, 0.2, 0.7}, {"1 s", 1, 0, 3, 1, 1.5}, {"2,000,000,000 ns", 0, 2000000000, 3, 2, 2.5}, {"1 ns", 0, 1, 3, 0, 0.1}, {"no time", 0, 0, 1, 1, 1.5}, {"-1 s", -1, 0, 1, 1, 1.5}, {"-1 ns", 0, -1, 1, 1, 1.5}};
	for (unsigned k = 0; k < sizeof waits / sizeof *waits; k++) {
		struct timed lb = {{0, 10, 0, F_WRLCK, SEEK_SET}, {waits[k].s, waits[k].ns}};
		double t0 = now(); alarm(waits[k].signal); int s = fcntl(b, LOCK_TIMED, &lb); int e = errno; alarm(0); double dt = now() - t0; errno = e;
		printf("  waiting %s, with a signal after %d s: %s %s\n", waits[k].name, waits[k].signal, r(s), dt >= waits[k].least - 0.01 && dt < waits[k].most ? "when expected" : "at another time");
	}
	{ struct timed lb = {{0, 10, 0, F_RDLCK, SEEK_SET}, {0, 100000000}}; printf("  to read them, 0.1 s: %s;", r(fcntl(b, LOCK_TIMED, &lb))); }
	{ struct timed lb = {{20, 10, 0, F_WRLCK, SEEK_SET}, {0, 100000000}}; printf(" other bytes: %s;", r(fcntl(b, LOCK_TIMED, &lb))); }
	{ struct timed lb = {{-5, 10, 0, F_WRLCK, SEEK_SET}, {0, 1000}}; printf(" from before the start: %s;", r(fcntl(b, LOCK_TIMED, &lb))); }
	{ struct timed lb = {{0, 10, 0, F_WRLCK, 9}, {0, 1000}}; printf(" from no place: %s\n", r(fcntl(b, LOCK_TIMED, &lb))); }
	{ pthread_t th; pthread_create(&th, 0, unlocker, 0); struct timed lb = {{0, 10, 0, F_WRLCK, SEEK_SET}, {2, 0}}; double t0 = now(); int s = fcntl(b, LOCK_TIMED, &lb); int e = errno; double dt = now() - t0; errno = e; pthread_join(th, 0);
	  struct flock q = {0, 10, 0, F_WRLCK, SEEK_SET}; printf("  waiting 2 s, and they are given up after 0.1 s: %s %s; the first open is then told they are locked: %s kind %d\n", r(s), dt >= 0.09 && dt < 1 ? "when expected" : "at another time", r(fcntl(a, OFD_GETLK, &q)), q.l_type); }
	close(a); close(b);

	printf("\nthe UUID of a file's volume (fsctl and ffsctl, APFS's request 96)\n");
	{ unsigned char u[8][16]; memset(u, 0xaa, sizeof u);
	  struct attrlist al = {ATTR_BIT_MAP_COUNT, 0, 0, ATTR_VOL_INFO | ATTR_VOL_UUID, 0, 0, 0}; struct { uint32_t len; unsigned char u[16]; } __attribute__((packed)) vol, sys;
	  getattrlist(hfile, &al, &vol, sizeof vol, 0); getattrlist(SYSFILE, &al, &sys, sizeof sys, 0);
	  printf("  of a file: %s; a directory: %s; a file in the home: %s; the home: %s;", r(fsctl("f", VOLUME_UUID, u[0], 0)), r(fsctl("d", VOLUME_UUID, u[1], 0)), r(fsctl(hfile, VOLUME_UUID, u[2], 0)), r(fsctl(h, VOLUME_UUID, u[3], 0)));
	  printf(" all one: %d, and what getattrlist says the volume's is: %d\n", !memcmp(u[0], u[1], 16) && !memcmp(u[1], u[2], 16) && !memcmp(u[2], u[3], 16), !memcmp(u[2], vol.u, 16));
	  printf("  of a file of the system volume: %s; a directory of it: %s;", r(fsctl(SYSFILE, VOLUME_UUID, u[4], 0)), r(fsctl(SYSDIR, VOLUME_UUID, u[5], 0)));
	  printf(" one: %d, the home's: %d, what getattrlist says the volume's is: %d\n", !memcmp(u[4], u[5], 16), !memcmp(u[4], u[2], 16), !memcmp(u[4], sys.u, 16));
	  symlink("f", "l");
	  printf("  of /dev/null: %s; of /dev: %s; of nothing: %s; with nowhere to put it: %s; by a link: %s; of the link itself (option 1): %s; with option 4: %s\n", r(fsctl("/dev/null", VOLUME_UUID, u[6], 0)), r(fsctl("/dev", VOLUME_UUID, u[6], 0)), r(fsctl("nothing", VOLUME_UUID, u[6], 0)), r(fsctl("f", VOLUME_UUID, 0, 0)), r(fsctl("l", VOLUME_UUID, u[6], 0)), r(fsctl("l", VOLUME_UUID, u[6], 1)), r(fsctl("f", VOLUME_UUID, u[6], 4)));
	  for (int i = 0; i < count; i++) { memset(u[7], 0xaa, 16); int s = ffsctl(all[i].fd, VOLUME_UUID, u[7], 0); int e = errno; const char *what = !memcmp(u[7], u[0], 16) ? "the file's volume's" : !memcmp(u[7], u[4], 16) ? "the system volume's" : u[7][0] == 0xaa && u[7][15] == 0xaa ? "nothing written" : "another"; errno = e; printf("  by descriptor, %s: %s, %s\n", all[i].name, r(s), what); } }

	printf("\na file's flags set if they are as expected (FSIOC_CAS_BSDFLAGS): {expected, new}, the answer, what they were said to be, and what they are after\n");
	{ int f = open("cas", O_RDWR | O_CREAT, 0600);
	  static const struct { uint32_t e, n; } tries[] = {{0, 8}, {0, 1}, {8, 1}, {1, 9}, {5, 0}, {9, 0x10000}, {9, 0x20}, {0, 0x20}, {5, 0x80000000}, {9, 0x8000}, {0x8000, 0x8001}, {0x8001, 0}, {0, 0}};
	  for (unsigned k = 0; k < sizeof tries / sizeof *tries; k++) { uint32_t c[3] = {tries[k].e, tries[k].n, 0xffffffff}; int s = ffsctl(f, CAS_FLAGS, c, 0); int e = errno; unsigned after = flags_of("cas"); errno = e; printf("  {%#x, %#x}: %s, %#x, %#x\n", tries[k].e, tries[k].n, r(s), c[2], after); }
	  { uint32_t c[3] = {0, 1, 0xffffffff}; int s = fsctl("cas", CAS_FLAGS, c, 0); int e = errno; unsigned after = flags_of("cas"); errno = e; printf("  by its path {0, 1}: %s, %#x, %#x", r(s), c[2], after); chflags("cas", 0); }
	  printf("; with nowhere to read them from: %s\n", r(ffsctl(f, CAS_FLAGS, 0, 0))); close(f);
	  { uint32_t c[3] = {0, 0x8000, 0xffffffff}; int s = fsctl("l", CAS_FLAGS, c, 1); int e = errno; unsigned l = flags_of("l"), o = flags_of("f"); errno = e; printf("  of a link itself (option 1) {0, 0x8000}: %s, %#x, the link's %#x and its file's %#x\n", r(s), c[2], l, o); }
	  { uint32_t c[3] = {0, 0x8000, 0xffffffff}; printf("  of nothing: %s; of /dev: %s\n", r(fsctl("nothing", CAS_FLAGS, c, 0)), r(fsctl("/dev", CAS_FLAGS, c, 0))); }
	  for (int i = 0; i < count; i++) { if (i > 0 && i < 3) continue; uint32_t c[3] = {0, 0x8000, 0xffffffff}; struct stat st; int s = ffsctl(all[i].fd, CAS_FLAGS, c, 0); int e = errno; int g = fstat(all[i].fd, &st); errno = e; printf("  %s {0, 0x8000}: %s, %#x", all[i].name, r(s), c[2]); if (!s && !g) printf(", %#x", st.st_flags); printf("\n"); }
	  { uint32_t c[3] = {0, 0x20, 0xffffffff}; printf("  a directory {0, 0x20}: %s; a file of the system volume {0, 0}: ", r(ffsctl(all[5].fd, CAS_FLAGS, c, 0))); c[1] = 0; printf("%s\n", r(ffsctl(all[10].fd, CAS_FLAGS, c, 0))); } }
	return 0;
}
