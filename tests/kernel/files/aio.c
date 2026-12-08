// What a process asks to be read, written and synced behind its back (aio_read, aio_write,
// aio_fsync, lio_listio), and what it is told when it asks after it (aio_error, aio_return,
// aio_suspend, aio_cancel): of files, which is all that may be asked; what may not be asked and
// why; how many it may have; the signal that tells of one done. Each is waited for before it is
// asked after, since when a kernel gets to it is the kernel's to say. It prints the same natively
// on a Mac as under ipswrun.
#include <aio.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static char buf[64];

static const char *said(long r) {
	static char text[8][48];
	static int next;
	char *t = text[next++ % 8];
	if (r < 0)
		snprintf(t, 48, "-1 (%s)", strerror(errno));
	else
		snprintf(t, 48, "%ld", r);
	return t;
}

static struct aiocb *block(int fd, size_t n, off_t off, int op) {
	struct aiocb *c = calloc(1, sizeof *c);
	c->aio_fildes = fd, c->aio_buf = buf, c->aio_nbytes = n, c->aio_offset = off, c->aio_lio_opcode = op;
	return c;
}

static struct aiocb *signalled(int fd, int notify, int signo) {
	struct aiocb *c = block(fd, 4, 0, 0);
	c->aio_sigevent.sigev_notify = notify, c->aio_sigevent.sigev_signo = signo, c->aio_sigevent.sigev_value.sival_int = 77;
	return c;
}

// done waits for one asked and says what came of it.
static const char *done(struct aiocb *c) {
	static char text[8][96];
	static int next;
	char *t = text[next++ % 8];
	const struct aiocb *list[1] = {c};
	int r;
	while ((r = aio_suspend(list, 1, NULL)) && errno == EINTR)
		;
	if (r) {
		snprintf(t, 96, "not to be waited for (%s)", strerror(errno));
		return t;
	}
	int e = aio_error(c);
	long n = aio_return(c);
	if (e)
		snprintf(t, 96, "error %s, %ld", e < 0 ? "-1" : strerror(e), n);
	else
		snprintf(t, 96, "%ld", n);
	return t;
}

// asked says what the call that asks said, and what came of it if it was taken on.
static const char *asked(int r, struct aiocb *c) {
	static char text[8][160];
	static int next;
	char *t = text[next++ % 8];
	if (r)
		snprintf(t, 160, "refused (%s)", strerror(errno));
	else
		snprintf(t, 160, "taken, %s", done(c));
	return t;
}

static const char *reading(struct aiocb *c) { return asked(aio_read(c), c); }
static const char *writing(struct aiocb *c) { return asked(aio_write(c), c); }
static const char *syncing(int how, struct aiocb *c) { return asked(aio_fsync(how, c), c); }

static struct aiocb *into(struct aiocb *c, void *where) {
	c->aio_buf = where;
	return c;
}

static struct aiocb *urgent(struct aiocb *c, int by) {
	c->aio_reqprio = by;
	return c;
}

static volatile int signals, code, pid, value;

static void caught(int sig, siginfo_t *info, void *context) {
	signals++, code = info->si_code, pid = info->si_pid, value = info->si_value.sival_int;
}

int main(void) {
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/aio.%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	if (mkdir(dir, 0700) || chdir(dir))
		return 1;
	int fd = open("file", O_CREAT | O_RDWR, 0644), ro = open("file", O_RDONLY), wo = open("file", O_WRONLY), end = open("file", O_WRONLY | O_APPEND);
	int other = open("other", O_CREAT | O_RDWR, 0644), folder = open(".", O_RDONLY), null = open("/dev/null", O_RDWR), ends[2];
	write(fd, "0123456789", 10);
	pipe(ends);
	struct aiocb *c, *never = block(fd, 4, 0, 0);
	struct timespec soon = {0, 1000000}, none = {0, 0}, wrong = {0, 2000000000}, before = {-1, 0};

	// Reading and writing.
	c = block(fd, 4, 3, 0);
	printf("read: %s", said(aio_read(c)));
	printf(", waited for: %s", said(aio_suspend((const struct aiocb *[]){c}, 1, NULL)));
	printf(", its error: %s, again: %s, what it came to: %s \"%.4s\"", said(aio_error(c)), said(aio_error(c)), said(aio_return(c)), buf);
	printf(", again: %s, its error then: %s\n", said(aio_return(c)), said(aio_error(c)));
	printf("read: past the end: %s; from beyond it: %s; of nothing: %s; from before the start: %s; to nowhere: %s; to NULL: %s; of more than INT_MAX: %s\n",
	       reading(block(fd, 64, 8, 0)), reading(block(fd, 4, 100, 0)), reading(block(fd, 0, 0, 0)),
	       reading(block(fd, 4, -1, 0)), reading(into(block(fd, 4, 0, 0), (void *)1)),
	       reading(into(block(fd, 4, 0, 0), NULL)), reading(block(fd, 0x80000000, 0, 0)));
	printf("read: of no descriptor: %s; of -1: %s; of one open to write: %s; of a pipe: %s; of a directory: %s; of /dev/null: %s; with no control block: %s\n",
	       reading(block(99, 4, 0, 0)), reading(block(-1, 4, 0, 0)), reading(block(wo, 4, 0, 0)),
	       reading(block(ends[0], 4, 0, 0)), reading(block(folder, 4, 0, 0)), reading(block(null, 4, 0, 0)), said(aio_read(NULL)));
	memcpy(buf, "ABCD", 4);
	printf("write: %s; beyond the end: %s; to one open to append, at 0: %s; of one open to read: %s; to a pipe: %s; to /dev/null: %s; with no control block: %s\n",
	       writing(block(fd, 2, 1, 0)), writing(block(fd, 1, 20, 0)), writing(block(end, 1, 0, 0)),
	       writing(block(ro, 2, 0, 0)), writing(block(ends[1], 2, 0, 0)), writing(block(null, 4, 0, 0)), said(aio_write(NULL)));
	struct stat st;
	fstat(fd, &st);
	pread(fd, buf, 10, 0);
	printf("the file then: %lld bytes, starting \"%.10s\"; the places of the descriptors: %lld, to append %lld\n", st.st_size, buf, lseek(fd, 0, SEEK_CUR), lseek(end, 0, SEEK_CUR));

	// Syncing.
	printf("fsync: O_SYNC: %s; O_DSYNC: %s; nothing: %s; of one open to read: %s; of no descriptor: %s; of /dev/null: %s; of a pipe: %s",
	       syncing(O_SYNC, block(fd, 0, 0, 0)), syncing(O_DSYNC, block(fd, 0, 0, 0)), syncing(0, block(fd, 0, 0, 0)),
	       syncing(O_SYNC, block(ro, 0, 0, 0)), syncing(O_SYNC, block(99, 0, 0, 0)), syncing(O_SYNC, block(null, 0, 0, 0)),
	       syncing(O_SYNC, block(ends[1], 0, 0, 0)));
	printf("; what is no way to: %s, with no control block: %s; with no control block: %s\n", said(aio_fsync(99, block(fd, 0, 0, 0))), said(aio_fsync(99, NULL)), said(aio_fsync(O_SYNC, NULL)));

	// One done and not taken back, and what is asked of others meanwhile.
	c = block(fd, 4, 0, 0);
	aio_read(c);
	aio_suspend((const struct aiocb *[]){c}, 1, NULL);
	printf("with one done: the same asked again: %s, to sync: %s", said(aio_read(c)), said(aio_fsync(O_SYNC, c)));
	printf("; the error of another: %s, of none: %s; what another came to: %s, none: %s\n", said(aio_error(never)), said(aio_error(NULL)), said(aio_return(never)), said(aio_return(NULL)));
	printf("cancel: it: %s; all of its descriptor: %s; all of another's: %s; all of no descriptor's: %s; all of a pipe's: %s; all of descriptor 0: %s\n", said(aio_cancel(fd, c)),
	       said(aio_cancel(fd, NULL)), said(aio_cancel(other, NULL)), said(aio_cancel(99, NULL)), said(aio_cancel(ends[0], NULL)), said(aio_cancel(0, NULL)));
	printf("cancel: another: %s; it by another descriptor: %s; one that cannot be read: %s\n", said(aio_cancel(fd, never)), said(aio_cancel(other, c)), said(aio_cancel(fd, (void *)1)));
	const struct aiocb *list[4] = {NULL, never, NULL, NULL};
	printf("wait: for another, a while: %s, no time: %s; for none: %s", said(aio_suspend(list, 4, &soon)), said(aio_suspend(list, 4, &none)), said(aio_suspend(list + 2, 2, &soon)));
	list[2] = c;
	printf("; for it among others: %s, again: %s; for no list: %s; for a list of none: %s, of -1: %s, of 256: ", said(aio_suspend(list, 4, &soon)), said(aio_suspend(list, 4, NULL)),
	       said(aio_suspend(NULL, 1, &soon)), said(aio_suspend(list, 0, &soon)), said(aio_suspend(list, -1, &soon)));
	const struct aiocb *many[257] = {c};
	printf("%s, of 257: %s; a time that is none: %s, one before now: %s, one that cannot be read: %s\n", said(aio_suspend(many, 256, &soon)), said(aio_suspend(many, 257, &soon)),
	       said(aio_suspend(list, 4, &wrong)), said(aio_suspend(list, 4, &before)), said(aio_suspend(list, 4, (void *)1)));
	printf("closing its descriptor: %s", said(close(other)));
	printf("; it then: %s\n", done(c));

	// The signal that tells of one done.
	struct sigaction action = {.sa_sigaction = caught, .sa_flags = SA_SIGINFO};
	sigaction(SIGUSR1, &action, NULL);
	sigset_t usr1, old;
	sigemptyset(&usr1), sigaddset(&usr1, SIGUSR1);
	sigprocmask(SIG_BLOCK, &usr1, &old);
	c = signalled(fd, SIGEV_SIGNAL, SIGUSR1);
	printf("read with a signal: %s", said(aio_read(c)));
	int got = 0;
	sigwait(&usr1, &got);
	printf("; the signal came: %d; it: %s\n", got == SIGUSR1, done(c));
	sigprocmask(SIG_SETMASK, &old, NULL);
	c = signalled(fd, SIGEV_SIGNAL, SIGUSR1);
	aio_read(c);
	while (!signals)
		usleep(1000);
	printf("caught: %d, its code %d, from %s, with %d; it: %s\n", signals, code, pid == getpid() ? "itself" : pid ? "another" : "nobody", value, done(c));
	signal(SIGUSR2, SIG_IGN);
	printf("read with a signal: not heeded: %s; 0: %s; 32: %s; SIGKILL: %s; SIGSTOP: %s; none, and no way to be told: %s\n", reading(signalled(fd, SIGEV_SIGNAL, SIGUSR2)),
	       reading(signalled(fd, SIGEV_SIGNAL, 0)), reading(signalled(fd, SIGEV_SIGNAL, 32)), reading(signalled(fd, SIGEV_SIGNAL, SIGKILL)),
	       reading(signalled(fd, SIGEV_SIGNAL, SIGSTOP)), reading(signalled(fd, SIGEV_NONE, 99)));
	printf("read told by: 2: %s; a thread: %s; 5: %s; a kqueue that is none: %s; with a priority: %s, one below none: %s\n", reading(signalled(fd, 2, SIGUSR1)),
	       reading(signalled(fd, SIGEV_THREAD, SIGUSR1)), reading(signalled(fd, 5, SIGUSR1)), reading(signalled(fd, 4, 0)),
	       reading(urgent(block(fd, 4, 0, 0), 5)), reading(urgent(block(fd, 4, 0, 0), -5)));

	// Several at once.
	struct aiocb *l[40] = {block(fd, 3, 0, LIO_READ), NULL, block(fd, 2, 4, LIO_WRITE), block(fd, 1, 0, LIO_NOP)};
	printf("several, waited for: %s", said(lio_listio(LIO_WAIT, l, 4, NULL)));
	printf("; the read: %s; the write: %s; the one to do nothing: %s\n", done(l[0]), done(l[2]), done(l[3]));
	l[0] = block(fd, 3, 0, LIO_READ), l[2] = block(fd, 2, 4, LIO_READ), l[3] = NULL;
	printf("several, not waited for: %s", said(lio_listio(LIO_NOWAIT, l, 4, NULL)));
	printf("; the reads: %s and %s\n", done(l[0]), done(l[2]));
	l[0] = l[2] = NULL;
	printf("several that are none: %s, not waited for: %s", said(lio_listio(LIO_WAIT, l, 4, NULL)), said(lio_listio(LIO_NOWAIT, l, 4, NULL)));
	printf("; one, to do nothing");
	int nops[] = {99, ends[0], wo, ro};
	const char *whose[] = {"no descriptor", "a pipe", "one open to write", "one open to read"};
	for (int i = 0; i < 4; i++) {
		l[0] = block(nops[i], 1, 0, LIO_NOP);
		printf("%s with %s: %s", i ? "," : "", whose[i], asked(lio_listio(LIO_WAIT, l, 1, NULL), l[0]));
	}
	printf("\n");
	for (int i = 0; i < 40; i++)
		l[i] = block(fd, 1, i % 10, LIO_READ);
	printf("several: 17: %s", said(lio_listio(LIO_WAIT, l, 17, NULL)));
	printf(", the last: %s", done(l[16]));
	for (int i = 0; i < 16; i++)
		aio_return(l[i]);
	printf("; 32: %s", said(lio_listio(LIO_WAIT, l, 32, NULL)));
	printf(", the last: %s", done(l[31]));
	for (int i = 0; i < 31; i++)
		aio_return(l[i]);
	printf("; 33: %s", said(lio_listio(LIO_WAIT, l, 33, NULL)));
	printf("; none: %s; -1: %s; in a way that is none: %s; with no list: %s; a list that cannot be read: %s\n", said(lio_listio(LIO_WAIT, l, 0, NULL)), said(lio_listio(LIO_WAIT, l, -1, NULL)),
	       said(lio_listio(9, l, 3, NULL)), said(lio_listio(LIO_WAIT, NULL, 3, NULL)), said(lio_listio(LIO_NOWAIT, (void *)1, 3, NULL)));
	l[1] = block(fd, 1, 0, 9);
	printf("several, one to do what there is not: %s", said(lio_listio(LIO_WAIT, l, 3, NULL)));
	printf("; the one before it: %s, after it: %s\n", done(l[0]), done(l[2]));
	l[1] = block(99, 1, 0, LIO_READ);
	printf("several, one of no descriptor: %s", said(lio_listio(LIO_NOWAIT, l, 3, NULL)));
	printf("; the one before it: %s, after it: %s\n", done(l[0]), done(l[2]));
	l[1] = block(fd, 1, 0, LIO_READ);
	struct sigevent tell = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1};
	signals = 0;
	sigprocmask(SIG_BLOCK, &usr1, &old);
	printf("several with a signal, not waited for: %s", said(lio_listio(LIO_NOWAIT, l, 3, &tell)));
	got = 0;
	sigwait(&usr1, &got);
	sigset_t pending;
	usleep(20000), sigpending(&pending);
	printf("; the signal came: %d, another: %d; they: %s, %s, %s\n", got == SIGUSR1, sigismember(&pending, SIGUSR1), done(l[0]), done(l[1]), done(l[2]));
	printf("several with a signal, waited for: %s", said(lio_listio(LIO_WAIT, l, 3, &tell)));
	usleep(20000), sigpending(&pending);
	printf("; a signal came: %d; they: %s, %s, %s\n", sigismember(&pending, SIGUSR1), done(l[0]), done(l[1]), done(l[2]));
	sigprocmask(SIG_SETMASK, &old, NULL);
	tell.sigev_notify = SIGEV_THREAD;
	printf("several told by a thread: %s", said(lio_listio(LIO_NOWAIT, l, 3, &tell)));
	tell.sigev_notify = SIGEV_SIGNAL, tell.sigev_signo = SIGKILL;
	printf("; by SIGKILL: %s; in a way that cannot be read: %s; the first then: %s\n", said(lio_listio(LIO_NOWAIT, l, 3, &tell)), said(lio_listio(LIO_NOWAIT, l, 3, (void *)1)), done(l[0]));

	// How many a process may have, and whose they are.
	static struct aiocb *kept[300];
	int n = 0, why = 0;
	for (; n < 300; n++) {
		kept[n] = block(fd, 1, 0, 0);
		if (aio_read(kept[n])) {
			why = errno;
			break;
		}
		aio_suspend((const struct aiocb *[]){kept[n]}, 1, NULL);
	}
	printf("asked and not taken back before one is refused: %d (%s); to sync then: %s", n, strerror(why), said(aio_fsync(O_SYNC, block(fd, 0, 0, 0))));
	printf("; taking one back: %s, and asking: %s\n", said(aio_return(kept[0])), reading(block(fd, 1, 0, 0)));
	for (int i = 1; i < n; i++)
		aio_return(kept[i]);
	c = block(fd, 4, 0, 0);
	aio_read(c);
	aio_suspend((const struct aiocb *[]){c}, 1, NULL);
	fflush(stdout);
	pid_t child = fork();
	if (!child) {
		printf("in a copy of the process: the error of its parent's: %s", said(aio_error(c)));
		printf("; one of its own: %s\n", asked(aio_read(c), c));
		fflush(stdout);
		_exit(0);
	}
	int status;
	waitpid(child, &status, 0);
	printf("the parent's own then: %s\n", done(c));
	return 0;
}
