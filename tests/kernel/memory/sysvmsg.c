// System V message queues (msgget, msgsnd, msgrcv, msgctl), which a Mac's kernel has and an
// iPhone's is built without: queues with a number, found by a key, of messages that each have
// a kind and are taken in the order they came, by kind or any. What it says of sizes and
// counts is the kernel's own limits (2048 bytes a queue, 40 queues, 40 messages and 16384
// bytes in all the queues together), so it is to be run on a Mac where nothing else has any.
// It removes all it makes. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/wait.h>
#include <unistd.h>

static int made[64], count;

static int kept(int id) {
	if (id >= 0 && count < 64)
		made[count++] = id;
	return id;
}

static void sweep(void) {
	for (int i = 0; i < count; i++)
		msgctl(made[i], IPC_RMID, NULL);
	count = 0;
}

static void ended(int sig) {
	sweep();
	_exit(100 + sig);
}

static void caught(int sig) { (void)sig; }

static const char *said(long r) {
	static char text[16][64];
	static int next;
	char *t = text[next++ % 16];
	if (r == -1)
		snprintf(t, 64, "%s", strerror(errno));
	else if (r == 0)
		snprintf(t, 64, "done");
	else
		snprintf(t, 64, "%ld", r);
	return t;
}

struct message {
	long kind;
	char text[4096];
};

static int put(int id, long kind, const char *text, int flags) {
	struct message m;
	m.kind = kind;
	size_t n = strlen(text);
	memcpy(m.text, text, n);
	return msgsnd(id, &m, n, flags);
}

// bulk sends so many bytes of a letter.
static int bulk(int id, long kind, size_t n, int flags) {
	struct message m;
	m.kind = kind;
	memset(m.text, 'x', sizeof m.text);
	return msgsnd(id, &m, n, flags);
}

// took takes a message and says what it was.
static const char *took(int id, size_t room, long kind, int flags) {
	static char text[8][160];
	static int next;
	char *t = text[next++ % 8];
	struct message m;
	memset(&m, '#', sizeof m);
	ssize_t n = msgrcv(id, &m, room, kind, flags);
	if (n < 0)
		snprintf(t, 160, "(%s)", strerror(errno));
	else
		snprintf(t, 160, "%zd of kind %ld \"%.*s\"%s", n, m.kind, (int)(n < 40 ? n : 40), m.text, m.text[n] == '#' ? "" : ", and more written");
	return t;
}

static void stat_(const char *when, int id) {
	struct msqid_ds d;
	memset(&d, 0x55, sizeof d);
	if (msgctl(id, IPC_STAT, &d)) {
		printf("%s: %s\n", when, strerror(errno));
		return;
	}
	printf("%s: mode %o, %lu messages of %lu bytes, of %lu at most; the owner is who made it: %d, and is the user: %d; its group likewise: %d %d; its key is none: %d; last put to by this process: %d, by none: %d; last taken from by this "
	       "process: %d, by none: %d; times put to, taken from, changed: %d %d %d; the rest: %d %d %d %d %d %d %d\n",
	       when, d.msg_perm.mode, (unsigned long)d.msg_qnum, (unsigned long)d.msg_cbytes, (unsigned long)d.msg_qbytes, d.msg_perm.uid == d.msg_perm.cuid, d.msg_perm.uid == getuid(), d.msg_perm.gid == d.msg_perm.cgid,
	       d.msg_perm.gid == getgid(), d.msg_perm._key == IPC_PRIVATE, d.msg_lspid == getpid(), d.msg_lspid == 0, d.msg_lrpid == getpid(), d.msg_lrpid == 0, d.msg_stime != 0, d.msg_rtime != 0, d.msg_ctime != 0, d.msg_pad1, d.msg_pad2,
	       d.msg_pad3, d.msg_pad4[0], d.msg_pad4[1], d.msg_pad4[2], d.msg_pad4[3]);
}

static const char *holds(int id) {
	static char text[4][64];
	static int next;
	char *t = text[next++ % 4];
	struct msqid_ds d;
	if (msgctl(id, IPC_STAT, &d))
		snprintf(t, 64, "(%s)", strerror(errno));
	else
		snprintf(t, 64, "%lu of %lu bytes", (unsigned long)d.msg_qnum, (unsigned long)d.msg_cbytes);
	return t;
}

static const char *came(pid_t child) {
	static char text[4][64];
	static int next;
	char *t = text[next++ % 4];
	int status;
	waitpid(child, &status, 0);
	if (WIFEXITED(status))
		snprintf(t, 64, "%s", WEXITSTATUS(status) ? strerror(WEXITSTATUS(status)) : "done");
	else
		snprintf(t, 64, "ended by signal %d", WTERMSIG(status));
	return t;
}

// A copy of the process that takes a message, or puts one, and says through its end how that
// went: 0 for done, and otherwise the error.
static pid_t taker(int id, long kind) {
	pid_t child = fork();
	if (!child) {
		count = 0;
		struct sigaction sa = {.sa_handler = caught, .sa_flags = SA_RESTART};
		sigaction(SIGUSR1, &sa, NULL);
		struct message m;
		_exit(msgrcv(id, &m, sizeof m.text, kind, 0) < 0 ? errno : 0);
	}
	return child;
}

static pid_t putter_of(int id, long kind, size_t n) {
	pid_t child = fork();
	if (!child) {
		count = 0;
		struct sigaction sa = {.sa_handler = caught, .sa_flags = SA_RESTART};
		sigaction(SIGUSR1, &sa, NULL);
		_exit(bulk(id, kind, n, 0) ? errno : 0);
	}
	return child;
}

static pid_t putter(int id, size_t n) { return putter_of(id, 1, n); }

static int mode_of(int id) {
	struct msqid_ds d;
	return msgctl(id, IPC_STAT, &d) ? -1 : d.msg_perm.mode;
}

// kinds says the kinds of the messages a queue holds, in their order, taking them.
static const char *kinds(int id) {
	static char text[2][96];
	static int next;
	char *t = text[next++ % 2];
	struct message m;
	int at = 0;
	t[0] = 0;
	while (msgrcv(id, &m, sizeof m.text, 0, IPC_NOWAIT) >= 0 && at < 80)
		at += snprintf(t + at, 96 - at, "%s%ld", at ? " " : "", m.kind);
	return t;
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	atexit(sweep);
	for (int s = 1; s < 32; s++)
		if (s != SIGKILL && s != SIGSTOP && s != SIGCHLD && s != SIGPIPE)
			signal(s, ended);
	signal(SIGPIPE, SIG_IGN);
	printf("the size of what is said of a queue: %zu\n", sizeof(struct msqid_ds));

	// A queue, a message put and taken.
	int id = kept(msgget(IPC_PRIVATE, IPC_CREAT | 0640));
	printf("a queue made: %s\n", id >= 0 ? "done" : strerror(errno));
	stat_("as made", id);
	printf("a message of kind 5 put: %s; it holds %s\n", said(put(id, 5, "hello", 0)), holds(id));
	stat_("with a message", id);
	printf("taken, any kind: %s; it holds %s\n", took(id, 100, 0, 0), holds(id));
	stat_("after it was taken", id);

	// By kind.
	put(id, 3, "three", 0);
	put(id, 1, "one", 0);
	put(id, 2, "two", 0);
	put(id, 3, "three again", 0);
	printf("of kinds 3, 1, 2, 3 put in that order: kind 2 taken: %s; the first of kind 2 or less: %s; of kind 3 or less: %s; any: %s; then %s\n", took(id, 100, 2, 0), took(id, 100, -2, 0), took(id, 100, -3, 0), took(id, 100, 0, 0), holds(id));
	put(id, 3, "three", 0);
	put(id, 1, "one", 0);
	printf("of kinds 3 and 1: the first of kind 3 or less: %s; then of kind 7, without waiting: %s; any, without waiting: %s; and again: %s\n", took(id, 100, -3, 0), took(id, 100, 7, IPC_NOWAIT), took(id, 100, 0, IPC_NOWAIT),
	       took(id, 100, 0, IPC_NOWAIT));

	// How long.
	put(id, 1, "twelve bytes", 0);
	printf("one of 12 bytes taken into room for 5: %s; it holds %s; cut short if need be: %s; it holds %s\n", took(id, 5, 0, 0), holds(id), took(id, 5, 0, MSG_NOERROR), holds(id));
	printf("one of no bytes put: %s; it holds %s; taken: %s\n", said(put(id, 9, "", 0)), holds(id), took(id, 100, 0, 0));
	printf("one of 2048 bytes: %s; with it, one of a byte, without waiting: %s; one of none: %s; it holds %s\n", said(bulk(id, 1, 2048, IPC_NOWAIT)), said(bulk(id, 1, 1, IPC_NOWAIT)), said(bulk(id, 1, 0, IPC_NOWAIT)), holds(id));
	took(id, 4096, 0, 0);
	took(id, 4096, 0, 0);
	printf("one of 2049 bytes: %s; of a kind of none: %s; of a kind below none: %s; from no memory: %s; then it holds %s\n", said(bulk(id, 1, 2049, IPC_NOWAIT)), said(put(id, 0, "x", IPC_NOWAIT)), said(put(id, -1, "x", IPC_NOWAIT)),
	       said(msgsnd(id, (void *)8, 4, IPC_NOWAIT)), holds(id));
	put(id, 4, "lost?", 0);
	printf("one taken into no memory: %s; then it holds %s\n", said(msgrcv(id, (void *)8, 100, 0, IPC_NOWAIT)), holds(id));
	took(id, 100, 0, IPC_NOWAIT);
	printf("a queue there is not: put to: %s; taken from: %s; said of: %s; one below nothing: %s; asked what is not asked of one (99): %s; said into no memory: %s\n", said(put(id + 0x10000, 1, "x", 0)),
	       said(msgrcv(id + 0x10000, (void *)8, 1, 0, 0)), said(msgctl(id + 0x10000, IPC_STAT, (void *)8)), said(put(-1, 1, "x", 0)), said(msgctl(id, 99, NULL)), said(msgctl(id, IPC_STAT, (void *)8)));

	// Waiting.
	pid_t child = taker(id, 0);
	usleep(100000);
	printf("a copy waits for a message; one is put: %s; it has it: %s; the queue holds %s\n", said(put(id, 1, "for the copy", 0)), came(child), holds(id));
	stat_("then", id);
	child = taker(id, 7);
	usleep(100000);
	put(id, 1, "of another kind", 0);
	usleep(100000);
	printf("a copy waits for kind 7; one of kind 1 is put, and stays: %s", holds(id));
	put(id, 7, "seven", 0);
	printf("; one of kind 7: it has it: %s; the queue holds %s\n", came(child), holds(id));
	took(id, 100, 0, 0);
	child = taker(id, 0);
	usleep(100000);
	kill(child, SIGUSR1);
	printf("a copy that waits is sent a signal it catches, to go on after: %s\n", came(child));
	bulk(id, 1, 2000, 0);
	child = putter(id, 100);
	usleep(100000);
	printf("a copy waits to put 100 bytes where 48 are free; one of 10, without waiting: %s; the queue holds %s", said(bulk(id, 2, 10, IPC_NOWAIT)), holds(id));
	printf("; the 2000 taken: %s; it has put its own: %s; the queue holds %s\n", took(id, 4096, 1, 0), came(child), holds(id));
	took(id, 4096, 0, IPC_NOWAIT);
	took(id, 4096, 0, IPC_NOWAIT);
	bulk(id, 1, 2048, 0);
	child = putter(id, 1);
	usleep(100000);
	kill(child, SIGUSR1);
	printf("a copy that waits to put is sent a signal it catches: %s\n", came(child));
	child = putter(id, 1);
	int other = kept(msgget(IPC_PRIVATE, IPC_CREAT | 0600));
	pid_t second = taker(other, 0);
	usleep(100000);
	printf("the queues removed while one waits to put and one to take: %s %s; they are told: %s; %s\n", said(msgctl(id, IPC_RMID, NULL)), said(msgctl(other, IPC_RMID, NULL)), came(child), came(second));
	printf("then said of: %s; removed again: %s\n", said(msgctl(id, IPC_STAT, (void *)8)), said(msgctl(id, IPC_RMID, NULL)));
	int next = kept(msgget(IPC_PRIVATE, IPC_CREAT | 0600));
	printf("the next made has the number one turn on: %d; it holds %s\n", next == id + 0x10000, holds(next));
	msgctl(next, IPC_RMID, NULL);
	count = 0;

	// One that waited to put, and is gone; and what lets another through.
	id = kept(msgget(IPC_PRIVATE, IPC_CREAT | 0600));
	bulk(id, 1, 2000, 0);
	child = putter_of(id, 8, 100);
	usleep(100000);
	printf("while a copy waits to put 100 bytes where 48 are free, the queue's mode says %o", mode_of(id));
	second = putter_of(id, 2, 10);
	usleep(100000);
	kill(child, SIGUSR1);
	printf("; another waits behind it to put 10, and the first is sent a signal: %s; the mode says %o; the queue holds %s\n", came(child), mode_of(id), holds(id));
	printf("one taken into too little room: %s", took(id, 5, 0, 0));
	usleep(100000);
	printf("; the queue holds %s; one of 10 of kind 3 put, without waiting: %s", holds(id), said(bulk(id, 3, 10, IPC_NOWAIT)));
	printf("; the one that waited has put its own: %s; the kinds in the queue: %s\n", came(second), kinds(id));
	bulk(id, 1, 2000, 0);
	child = putter_of(id, 8, 100);
	usleep(100000);
	second = putter_of(id, 2, 10);
	usleep(100000);
	kill(child, SIGUSR1);
	came(child);
	printf("the same again, and then one of a kind of none put, without waiting: %s", said(bulk(id, 0, 10, IPC_NOWAIT)));
	printf("; the one that waited has put its own: %s; the kinds in the queue: %s\n", came(second), kinds(id));
	other = kept(msgget(IPC_PRIVATE, IPC_CREAT | 0600));
	int filled;
	for (filled = 0; filled < 60 && bulk(other, 1, 0, IPC_NOWAIT) == 0; filled++)
		;
	child = putter_of(id, 5, 1);
	usleep(100000);
	printf("with %d messages in another queue, a copy waits to put one in this, which is empty: its mode says %o; it is removed: %s", filled, mode_of(id), said(msgctl(id, IPC_RMID, NULL)));
	usleep(100000);
	next = kept(msgget(IPC_PRIVATE, IPC_CREAT | 0600));
	printf("; the next queue made has its number one turn on: %d", next == id + 0x10000);
	printf("; one taken from the other queue: %s; the copy is told: %s\n", took(other, 10, 0, IPC_NOWAIT), came(child));
	msgctl(next, IPC_RMID, NULL);
	msgctl(other, IPC_RMID, NULL);
	count = 0;

	// A message written where only part of it can be.
	id = kept(msgget(IPC_PRIVATE, IPC_CREAT | 0600));
	char *pages = mmap(NULL, 2 * 16384, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	munmap(pages + 16384, 16384);
	memset(pages, '#', 16384);
	bulk(id, 6, 100, 0);
	char *at = pages + 16384 - 8 - 21;
	ssize_t got = msgrcv(id, at, 100, 0, IPC_NOWAIT);
	int written = 0;
	while (written < 21 && at[8 + written] == 'x')
		written++;
	printf("one of 100 bytes taken where there is memory for its kind and 21 of them: %s; its kind is written: %d; of its bytes, %d; the queue holds %s\n", said(got), *(long *)at == 6, written, holds(id));
	bulk(id, 6, 100, 0);
	at = pages + 16384 - 5;
	got = msgrcv(id, at, 100, 0, IPC_NOWAIT);
	printf("where there is memory for 5 bytes of its kind: %s; the first of them written: %d; the queue holds %s\n", said(got), at[0] == 6, holds(id));
	msgctl(id, IPC_RMID, NULL);
	count = 0;

	// By a key.
	key_t key = 0x5c000000 | (getpid() & 0xffffff);
	int k = kept(msgget(key, IPC_CREAT | IPC_EXCL | 0640));
	printf("made by a key: %s; made again to be the only: %s; found: %d; found asking to make it: %d\n", k >= 0 ? "done" : strerror(errno), said(msgget(key, IPC_CREAT | IPC_EXCL | 0640)), msgget(key, 0) == k, msgget(key, IPC_CREAT | 0640) == k);
	printf("found with the mode it has: %d; with less: %d; with the group's more (0660): %d; with the owner's more (0740): %s; to be the only, with the owner's more: %s\n", msgget(key, 0640) == k, msgget(key, 0400) == k, msgget(key, 0660) == k,
	       said(msgget(key, 0740)), said(msgget(key, IPC_CREAT | IPC_EXCL | 0740)));
	struct msqid_ds d, e;
	msgctl(k, IPC_STAT, &d);
	printf("a key nothing has: %s; it says its key: %d; removed: %s; its key then finds: %s\n", said(msgget(key + 1, 0600)), d.msg_perm._key == key, said(msgctl(k, IPC_RMID, NULL)), said(msgget(key, 0)));
	count = 0;

	// Its mode, owner and room changed.
	id = kept(msgget(IPC_PRIVATE, IPC_CREAT | 0600));
	msgctl(id, IPC_STAT, &d);
	d.msg_perm.mode = 07400;
	d.msg_perm.cuid = 12345;
	d.msg_qnum = 9;
	printf("its mode set to 7400: %s\n", said(msgctl(id, IPC_SET, &d)));
	stat_("then", id);
	printf("put to: %s; taken from, without waiting: %s\n", said(put(id, 1, "x", IPC_NOWAIT)), took(id, 10, 0, IPC_NOWAIT));
	d.msg_perm.mode = 0200;
	msgctl(id, IPC_SET, &d);
	printf("with a mode of 200: said of: %s; put to: %s; taken from: %s\n", said(msgctl(id, IPC_STAT, &e)), said(put(id, 1, "x", IPC_NOWAIT)), took(id, 10, 0, IPC_NOWAIT));
	d.msg_perm.mode = 0600;
	d.msg_qbytes = 100;
	printf("its room set to 100 bytes, with one in it: %s; it holds %s; one of 100 put, without waiting: %s; of 99: %s; of 101: %s\n", said(msgctl(id, IPC_SET, &d)), holds(id), said(bulk(id, 1, 100, IPC_NOWAIT)), said(bulk(id, 1, 99, IPC_NOWAIT)),
	       said(bulk(id, 1, 101, IPC_NOWAIT)));
	d.msg_qbytes = 50;
	printf("its room set to 50 with 100 in it: %s; it holds %s; taken: %s\n", said(msgctl(id, IPC_SET, &d)), holds(id), took(id, 10, 0, IPC_NOWAIT | MSG_NOERROR));
	d.msg_qbytes = 51;
	printf("set to 51, which is more: %s", said(msgctl(id, IPC_SET, &d)));
	d.msg_qbytes = 0;
	printf("; to none: %s; set from no memory: %s\n", said(msgctl(id, IPC_SET, &d)), said(msgctl(id, IPC_SET, (void *)8)));
	d.msg_qbytes = 50;
	d.msg_perm.uid = 12345;
	d.msg_perm.gid = 54321;
	printf("given to another user and group, by the one who made it: %s\n", said(msgctl(id, IPC_SET, &d)));
	msgctl(id, IPC_STAT, &e);
	printf("it then says the owner %d and group %d, and who made it is still the user: %d; removed: %s\n", e.msg_perm.uid, e.msg_perm.gid, e.msg_perm.cuid == getuid(), said(msgctl(id, IPC_RMID, NULL)));
	count = 0;

	// How many, how much.
	int n;
	for (n = 0; n < 60 && kept(msgget(IPC_PRIVATE, IPC_CREAT | 0600)) >= 0; n++)
		;
	printf("queues: %d made, then %s\n", n, strerror(errno));
	int full;
	for (full = 0; full < n && bulk(made[full], 1, 2048, IPC_NOWAIT) == 0; full++)
		;
	printf("one of 2048 bytes put in each: %d take it, then %s; in the next, one of a byte: %s; one of none: %s\n", full, strerror(errno), said(bulk(made[full], 1, 1, IPC_NOWAIT)), said(bulk(made[full], 1, 0, IPC_NOWAIT)));
	for (int i = 0; i <= full; i++)
		while (msgrcv(made[i], &(struct message){0}, 4096, 0, IPC_NOWAIT) >= 0)
			;
	int nothing;
	for (nothing = 0; nothing < 60 && bulk(made[nothing % n], 1, 0, IPC_NOWAIT) == 0; nothing++)
		;
	printf("messages of no bytes, one to a queue and round again: %d go in, then %s\n", nothing, strerror(errno));
	printf("one queue removed with its message: %s; then one more goes in another: %s\n", said(msgctl(made[0], IPC_RMID, NULL)), said(bulk(made[1], 1, 0, IPC_NOWAIT)));
	sweep();
	id = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
	printf("all removed, one more queue: %s; a message in it: %s\n", id >= 0 ? "done" : strerror(errno), said(put(id, 1, "x", IPC_NOWAIT)));
	msgctl(id, IPC_RMID, NULL);
	return 0;
}
