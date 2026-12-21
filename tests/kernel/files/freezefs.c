// F_FREEZE_FS and F_THAW_FS as root: what is no vnode, devfs's, one who is neither root nor
// the mount's owner, a thaw of what is not frozen or by another process, and what other
// processes are held from while a volume is frozen and what not. (What the process that froze
// a volume writes to it never returns, nor does a second freeze by it.) A name that is nowhere
// is EFAULT while the volume is frozen; without an argument, a directory made by the path /tmp
// on the data volume waits for the thaw.
//
// Run as root. With an argument, the volume frozen is that directory's (natively, a disk image's
// volume: never the system or data volume of a Mac in use); without, a directory made in
// $TMPDIR's. It never freezes twice from one process, which never returns, and an alarm thaws
// from the same process if it is not done in 10 s.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int frozen = -1;

static void watchdog(int sig) {
	(void)sig;
	if (frozen >= 0) fcntl(frozen, F_THAW_FS);
	_exit(9);
}

static int ask(int fd, int cmd) { return fcntl(fd, cmd) < 0 ? -errno : 0; }

static char dir[1024], at[1100];
static const char *in(const char *name) {
	snprintf(at, sizeof at, "%s/%s", dir, name);
	return at;
}

// another runs what in a child and tells by the pipe once it is done; done is whether it was
// within the second, and the parent thaws if asked before it looks again.
static int report[2];
static void another(const char *what) {
	pid_t pid = fork();
	if (pid < 0) exit(3);
	if (pid) return;
	int r = 0;
	if (!strcmp(what, "stat")) {
		struct stat st;
		r = stat(in("old"), &st) < 0 ? -errno : 0;
	} else if (!strcmp(what, "read")) {
		char b[8];
		int fd = open(in("old"), O_RDONLY);
		r = fd < 0 || read(fd, b, sizeof b) < 0 ? -errno : 0;
	} else if (!strcmp(what, "open")) {
		int fd = open(in("old"), O_WRONLY);
		r = fd < 0 ? -errno : 0;
	} else if (!strcmp(what, "make")) {
		int fd = open(in("new"), O_CREAT | O_WRONLY, 0644);
		r = fd < 0 || write(fd, "x", 1) < 0 ? -errno : 0;
	} else if (!strcmp(what, "mkdir")) {
		r = mkdir(in("sub"), 0755) < 0 ? -errno : 0;
	} else if (!strcmp(what, "nowhere")) { // a name that cannot be read is refused then and there
		r = unlink((const char *)8) < 0 ? -errno : 0;
	} else if (!strcmp(what, "tmp")) { // the data volume's /private/tmp, by its link
		snprintf(at, sizeof at, "/tmp/freezefs-%d", getpid());
		r = mkdir(at, 0755) < 0 ? -errno : 0;
		rmdir(at);
	} else if (!strcmp(what, "thaw")) {
		int fd = open(dir, O_RDONLY);
		r = ask(fd, F_THAW_FS);
	}
	dprintf(report[1], "%s %d\n", what, r);
	_exit(0);
}

static int byName(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

// heard reads what the children have told within ms milliseconds.
static void heard(const char *when, int ms) {
	char buf[512];
	int n = 0;
	struct pollfd p = {report[0], POLLIN, 0};
	while (poll(&p, 1, ms) > 0) {
		int got = read(report[0], buf + n, sizeof buf - 1 - n);
		if (got <= 0) break;
		n += got;
		ms = 200;
	}
	buf[n] = 0;
	char *lines[16];
	int count = 0;
	for (char *line = strtok(buf, "\n"); line && count < 16; line = strtok(NULL, "\n")) lines[count++] = line;
	qsort(lines, count, sizeof *lines, byName); // in the order of their names, whichever ends first
	for (int i = 0; i < count; i++) printf("%s: %s\n", when, lines[i]);
}

int main(int argc, char **argv) {
	if (argc > 1) {
		snprintf(dir, sizeof dir, "%s/freezefs", argv[1]);
	} else {
		const char *tmp = getenv("TMPDIR");
		snprintf(dir, sizeof dir, "%s/freezefs", tmp ? tmp : "/tmp");
	}
	mkdir(dir, 0755);
	unlink(in("new"));
	rmdir(in("sub"));
	int old = open(in("old"), O_CREAT | O_WRONLY | O_TRUNC, 0644);
	if (old < 0 || write(old, "hello", 5) != 5) return 2;
	close(old);

	int p[2];
	if (pipe(p) < 0) return 2;
	int null = open("/dev/null", O_RDONLY), devdir = open("/dev", O_RDONLY);
	printf("pipe %d/%d null %d/%d dev %d/%d\n", ask(p[0], F_FREEZE_FS), ask(p[0], F_THAW_FS), ask(null, F_FREEZE_FS),
	       ask(null, F_THAW_FS), ask(devdir, F_FREEZE_FS), ask(devdir, F_THAW_FS));

	int fd = open(dir, O_RDONLY);
	if (fd < 0) return 2;
	printf("thaw unfrozen %d\n", ask(fd, F_THAW_FS));
	fflush(stdout);
	pid_t pid = fork();
	if (pid == 0) {
		if (setuid(-2) < 0) _exit(4);
		printf("nobody: freeze %d thaw %d\n", ask(fd, F_FREEZE_FS), ask(fd, F_THAW_FS));
		fflush(stdout);
		_exit(0);
	}
	waitpid(pid, NULL, 0);

	if (pipe(report) < 0) return 2;
	signal(SIGALRM, watchdog);
	alarm(10);
	int r = ask(fd, F_FREEZE_FS);
	printf("freeze %d\n", r);
	fflush(stdout);
	if (r != 0) return 1;
	frozen = fd;
	const char *whats[] = {"stat", "read", "open", "make", "mkdir", "nowhere", "thaw"};
	for (unsigned i = 0; i < sizeof whats / sizeof *whats; i++) another(whats[i]);
	if (argc == 1) another("tmp"); // the data volume is the one frozen
	heard("frozen", 1000);
	r = ask(fd, F_THAW_FS);
	frozen = -1;
	printf("thaw %d\n", r);
	fflush(stdout);
	heard("thawed", 2000);
	printf("thaw again %d\n", ask(fd, F_THAW_FS));
	while (wait(NULL) > 0) {
	}
	return 0;
}
