// System V semaphores (semget, semop, semctl), which a Mac's kernel has and an iPhone's is
// built without: sets of counters with a number, found by a key, that processes add to, take
// from and wait on, several at once or none; what a process did and asked to have undone is
// undone when it ends. It removes all it makes. It prints the same natively on a Mac as under
// ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/sem.h>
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
		semctl(made[i], 0, IPC_RMID);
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

static int val(int id, int n) { return semctl(id, n, GETVAL); }

// all says every counter of a set.
static const char *all(int id, int n) {
	static char text[4][128];
	static int next;
	char *t = text[next++ % 4];
	unsigned short v[16];
	memset(v, 0x55, sizeof v);
	union semun arg = {.array = v};
	if (semctl(id, 0, GETALL, arg)) {
		snprintf(t, 128, "(%s)", strerror(errno));
		return t;
	}
	int at = 0;
	for (int i = 0; i < n; i++)
		at += snprintf(t + at, 128 - at, "%s%d", i ? " " : "", v[i]);
	snprintf(t + at, 128 - at, "%s", v[n] == 0x5555 ? "" : " and more");
	return t;
}

static int op(int id, int n, int by, int flags) {
	struct sembuf b = {n, by, flags};
	return semop(id, &b, 1);
}

static int setval(int id, int n, int to) {
	union semun arg = {.val = to};
	return semctl(id, n, SETVAL, arg);
}

static void stat_(const char *when, int id) {
	struct semid_ds d;
	memset(&d, 0x55, sizeof d);
	union semun arg = {.buf = &d};
	if (semctl(id, 0, IPC_STAT, arg)) {
		printf("%s: %s\n", when, strerror(errno));
		return;
	}
	printf("%s: mode %o, %d counters; the owner is who made it: %d, and is the user: %d; its group likewise: %d %d; its key is none: %d; times used, changed: %d %d; the rest: %d %d %d %d %d %d\n", when, d.sem_perm.mode, d.sem_nsems,
	       d.sem_perm.uid == d.sem_perm.cuid, d.sem_perm.uid == getuid(), d.sem_perm.gid == d.sem_perm.cgid, d.sem_perm.gid == getgid(), d.sem_perm._key == IPC_PRIVATE, d.sem_otime != 0, d.sem_ctime != 0, d.sem_pad1, d.sem_pad2,
	       d.sem_pad3[0], d.sem_pad3[1], d.sem_pad3[2], d.sem_pad3[3]);
}

// until waits, a while at most, for a count of a set's to be what is looked for.
static int until(int id, int n, int what, int want) {
	for (int i = 0; i < 3000; i++) {
		if (semctl(id, n, what) == want)
			return 1;
		usleep(1000);
	}
	return 0;
}

// waiter is a copy of the process that does one thing to a counter and says through its end
// how that went: 0 for done, and otherwise the error.
static pid_t waiter(int id, int n, int by, int flags) {
	pid_t child = fork();
	if (!child) {
		count = 0;
		struct sigaction sa = {.sa_handler = caught, .sa_flags = SA_RESTART};
		sigaction(SIGUSR1, &sa, NULL);
		_exit(op(id, n, by, flags) ? errno : 0);
	}
	return child;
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

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	atexit(sweep);
	for (int s = 1; s < 32; s++)
		if (s != SIGKILL && s != SIGSTOP && s != SIGCHLD && s != SIGPIPE)
			signal(s, ended);
	signal(SIGPIPE, SIG_IGN);
	printf("the size of what is said of a set: %zu, and of one thing done: %zu\n", sizeof(struct semid_ds), sizeof(struct sembuf));

	// A set made, read and set.
	int id = kept(semget(IPC_PRIVATE, 3, IPC_CREAT | 0640));
	printf("a set of 3 made: %s\n", id >= 0 ? "done" : strerror(errno));
	stat_("as made", id);
	printf("its counters: %s; the second: %d; who last changed it is nobody: %d; waiting for more: %d, for none: %d\n", all(id, 3), val(id, 1), semctl(id, 1, GETPID) == 0, semctl(id, 1, GETNCNT), semctl(id, 1, GETZCNT));
	printf("the second set to 5: %s; then %s; who last changed it is this process: %d\n", said(setval(id, 1, 5)), all(id, 3), semctl(id, 1, GETPID) == getpid());
	printf("set to 32767: %s; to 32768: %s; to one below nothing: %s; then %d\n", said(setval(id, 1, 32767)), said(setval(id, 1, 32768)), said(setval(id, 1, -1)), val(id, 1));
	unsigned short three[3] = {1, 2, 65535};
	union semun arg = {.array = three};
	printf("all set to 1, 2 and 65535: %s; then %s; the third read alone: %d; who last changed the first is this process: %d\n", said(semctl(id, 0, SETALL, arg)), all(id, 3), val(id, 2), semctl(id, 0, GETPID) == getpid());
	stat_("after they were set", id);
	printf("a fourth read: %s; one before the first: %s; a fourth set: %s; who changed a fourth: %s; waiting for a fourth: %s %s\n", said(val(id, 3)), said(val(id, -1)), said(setval(id, 3, 1)), said(semctl(id, 3, GETPID)),
	       said(semctl(id, 3, GETNCNT)), said(semctl(id, 3, GETZCNT)));
	arg.array = (void *)8;
	printf("all read into no memory: %s; set from none: %s; said into none: %s; set from none: %s\n", said(semctl(id, 0, GETALL, arg)), said(semctl(id, 0, SETALL, arg)), said(semctl(id, 0, IPC_STAT, arg)), said(semctl(id, 0, IPC_SET, arg)));
	printf("then %s\n", all(id, 3));
	printf("asked what is not asked of one (99): %s; of a set there is not: %s; of one below nothing: %s; done to one there is not: %s\n", said(semctl(id, 0, 99)), said(semctl(id + 0x10000, 0, GETVAL)), said(semctl(-1, 0, GETVAL)),
	       said(op(id + 0x10000, 0, 1, 0)));

	// Things done to it.
	setval(id, 0, 0);
	setval(id, 1, 0);
	setval(id, 2, 0);
	printf("2 added to the first: %s; then %s; 1 taken: %s; then %s\n", said(op(id, 0, 2, 0)), all(id, 3), said(op(id, 0, -1, 0)), all(id, 3));
	stat_("after something was done", id);
	printf("5 taken, without waiting: %s; none awaited, without waiting: %s; none awaited of the second: %s; then %s\n", said(op(id, 0, -5, IPC_NOWAIT)), said(op(id, 0, 0, IPC_NOWAIT)), said(op(id, 1, 0, 0)), all(id, 3));
	struct sembuf two[2] = {{0, 4, 0}, {1, -100, IPC_NOWAIT}};
	printf("4 added to the first and 100 taken from the second, at once: %s; then %s\n", said(semop(id, two, 2)), all(id, 3));
	struct sembuf past[2] = {{0, 4, 0}, {7, 1, 0}};
	printf("4 added to the first and 1 to an eighth: %s; then %s\n", said(semop(id, past, 2)), all(id, 3));
	struct sembuf same[3] = {{2, 3, 0}, {2, -2, 0}, {2, 0, IPC_NOWAIT}};
	printf("to the third 3 added, 2 taken, none awaited, at once: %s; then %s\n", said(semop(id, same, 3)), all(id, 3));
	struct sembuf six[6] = {{0, 1, 0}, {0, 1, 0}, {0, 1, 0}, {0, 1, 0}, {0, 1, 0}, {0, 1, 0}};
	printf("5 things at once: %s; 6: %s; none: %s; fewer than none: %s; from no memory: %s; then %s\n", said(semop(id, six, 5)), said(semop(id, six, 6)), said(semop(id, six, 0)), said(semop(id, six, (size_t)-1)), said(semop(id, (void *)8, 1)),
	       all(id, 3));
	setval(id, 0, 32767);
	printf("1 added to 32767: %s; then %d; 32767 more: %s; then %d; 2 more: %s; then %d\n", said(op(id, 0, 1, 0)), val(id, 0), said(op(id, 0, 32767, 0)), val(id, 0), said(op(id, 0, 2, 0)), val(id, 0));

	// Waiting.
	setval(id, 0, 0);
	pid_t child = waiter(id, 0, -2, 0);
	printf("a copy takes 2 of none: it waits: %d; 1 added, it still waits: %d", until(id, 0, GETNCNT, 1), (op(id, 0, 1, 0), usleep(20000), semctl(id, 0, GETNCNT)));
	op(id, 0, 1, 0);
	printf("; another, it has it: %s; then %d, and nobody waits: %d; who last changed it is the copy: %d\n", came(child), val(id, 0), semctl(id, 0, GETNCNT) == 0, semctl(id, 0, GETPID) == child);
	setval(id, 0, 3);
	child = waiter(id, 0, 0, 0);
	printf("a copy awaits none of 3: it waits: %d, and not for more: %d; 3 taken: %s; it has it: %s\n", until(id, 0, GETZCNT, 1), semctl(id, 0, GETNCNT), said(op(id, 0, -3, 0)), came(child));
	child = waiter(id, 0, -1, 0);
	until(id, 0, GETNCNT, 1);
	kill(child, SIGUSR1);
	printf("a copy that waits is sent a signal it catches, to go on after: %s; then nobody waits: %d\n", came(child), semctl(id, 0, GETNCNT));
	child = waiter(id, 0, -1, 0);
	setval(id, 1, 1);
	pid_t other = waiter(id, 1, 0, 0);
	until(id, 0, GETNCNT, 1);
	until(id, 1, GETZCNT, 1);
	printf("the set removed while two wait: %s; they are told: %s; %s\n", said(semctl(id, 0, IPC_RMID)), came(child), came(other));
	printf("then read: %s; removed again: %s\n", said(val(id, 0)), said(semctl(id, 0, IPC_RMID)));
	int next = kept(semget(IPC_PRIVATE, 1, IPC_CREAT | 0600));
	printf("the next made has the number one turn on: %d; its counter: %d\n", next == id + 0x10000, val(next, 0));
	semctl(next, 0, IPC_RMID);

	// Undone when the process ends.
	id = kept(semget(IPC_PRIVATE, 12, IPC_CREAT | 0600));
	child = fork();
	if (!child) {
		count = 0;
		op(id, 0, 3, SEM_UNDO);
		op(id, 1, 5, SEM_UNDO);
		op(id, 1, -4, 0);
		op(id, 2, 2, 0);
		op(id, 2, -1, SEM_UNDO);
		op(id, 3, 6, SEM_UNDO);
		setval(id, 3, 9);
		op(id, 4, 2, SEM_UNDO);
		op(id, 4, -2, SEM_UNDO);
		op(id, 4, 7, 0);
		_exit(0);
	}
	waitpid(child, NULL, 0);
	printf("a copy adds 3 to be undone; adds 5 to be undone and takes 4; adds 2 and takes 1 to be undone; adds 6 to be undone and sets 9; adds 2 and takes 2, both to be undone, and adds 7; and ends: %s\n", all(id, 12));
	setval(id, 0, 0);
	setval(id, 1, 0);
	setval(id, 2, 0);
	setval(id, 3, 0);
	setval(id, 4, 0);
	int told[2], held[2];
	pipe(told);
	pipe(held);
	child = fork();
	if (!child) {
		count = 0;
		close(told[0]);
		close(held[1]);
		op(id, 0, 1, SEM_UNDO);
		pid_t grand = fork();
		if (!grand)
			_exit(0);
		waitpid(grand, NULL, 0);
		char line[200];
		int len = snprintf(line, sizeof line, "a copy adds 1 to be undone, and a copy of it ends: %d\n", val(id, 0));
		write(told[1], line, len);
		fcntl(told[1], F_SETFD, FD_CLOEXEC);
		dup2(held[0], 0);
		execl("/bin/cat", "cat", NULL);
		_exit(9);
	}
	close(told[1]);
	close(held[0]);
	char text[300];
	ssize_t got, sum = 0;
	while ((got = read(told[0], text + sum, sizeof text - 1 - sum)) > 0)
		sum += got;
	text[sum] = 0;
	printf("%s", text);
	printf("it becomes another program: %d", val(id, 0));
	close(held[1]);
	waitpid(child, NULL, 0);
	printf("; which ends: %d\n", val(id, 0));
	child = fork();
	if (!child) {
		count = 0;
		struct sembuf five[5];
		int r[3];
		for (int round = 0; round < 3; round++) {
			for (int i = 0; i < 5; i++)
				five[i] = (struct sembuf){round * 5 + i < 12 ? round * 5 + i : 11, 1, SEM_UNDO};
			r[round] = semop(id, five, round < 2 ? 5 : 2) ? errno : 0;
		}
		char line[200];
		int len = snprintf(line, sizeof line, "a copy adds 1 to be undone to 5 counters, to 5 more, and to 2 more: %s; %s; %s; then %s\n", r[0] ? strerror(r[0]) : "done", r[1] ? strerror(r[1]) : "done", r[2] ? strerror(r[2]) : "done", all(id, 12));
		write(1, line, len);
		_exit(0);
	}
	waitpid(child, NULL, 0);
	printf("and after it has ended %s\n", all(id, 12));
	semctl(id, 0, IPC_RMID);

	// Those that wait, and what is undone, once more.
	id = kept(semget(IPC_PRIVATE, 2, IPC_CREAT | 0600));
	child = waiter(id, 0, -1, 0);
	until(id, 0, GETNCNT, 1);
	kill(child, SIGKILL);
	printf("a copy that waits is ended: %s; then nobody waits: %d; 1 added: %s; it is there: %d, and who last changed it is this process: %d\n", came(child), semctl(id, 0, GETNCNT), said(op(id, 0, 1, 0)), val(id, 0),
	       semctl(id, 0, GETPID) == getpid());
	setval(id, 0, 0);
	child = fork();
	if (!child) {
		count = 0;
		struct sigaction sa = {.sa_handler = caught};
		sigaction(SIGUSR1, &sa, NULL);
		int first = op(id, 0, -1, 0) ? errno : 0;
		int second = op(id, 0, -1, 0) ? errno : 0;
		_exit(first == EINTR && second == 0 ? 0 : 50);
	}
	until(id, 0, GETNCNT, 1);
	kill(child, SIGUSR1);
	usleep(50000);
	printf("a copy whose wait a signal ends waits again: those that wait: %d", semctl(id, 0, GETNCNT));
	op(id, 0, 1, 0);
	printf("; 1 added, it has it: %s; then %d\n", came(child), val(id, 0));
	child = fork();
	if (!child) {
		count = 0;
		int first = op(id, 0, -1, 0) ? errno : 0;
		int second = op(id, 1, -1, 0) ? errno : 0;
		_exit(first || second ? 50 : 0);
	}
	until(id, 0, GETNCNT, 1);
	op(id, 0, 1, 0);
	printf("a copy takes 1 of the first and then 1 of the second: with 1 added to the first it waits for the second: %d, and not for the first: %d", until(id, 1, GETNCNT, 1), semctl(id, 0, GETNCNT));
	op(id, 0, 1, 0);
	usleep(50000);
	printf("; 1 more added to the first stays: %d, and it still waits: %d", val(id, 0), semctl(id, 1, GETNCNT));
	op(id, 1, 1, 0);
	printf("; 1 added to the second, it is done: %s; then %s\n", came(child), all(id, 2));
	setval(id, 0, 1);
	setval(id, 1, 1);
	int gate[2];
	pipe(gate);
	pid_t undoer = fork();
	if (!undoer) {
		count = 0;
		close(gate[1]);
		op(id, 0, -1, SEM_UNDO);
		op(id, 1, -1, SEM_UNDO);
		char byte;
		read(gate[0], &byte, 1);
		_exit(0);
	}
	close(gate[0]);
	until(id, 1, GETVAL, 0);
	child = fork();
	if (!child) {
		count = 0;
		close(gate[1]);
		struct sembuf both[2] = {{0, -1, 0}, {1, 0, 0}};
		_exit(semop(id, both, 2) ? errno : 0);
	}
	until(id, 0, GETNCNT, 1);
	close(gate[1]);
	waitpid(undoer, NULL, 0);
	usleep(50000);
	printf("a copy takes 1 of each to be undone; another waits to take 1 of the first and for none of the second; the first copy ends: %s; it waits for none of the second: %d", all(id, 2), semctl(id, 1, GETZCNT));
	setval(id, 1, 0);
	printf("; the second set to none, it is done: %s; then %s\n", came(child), all(id, 2));
	setval(id, 0, 0);
	child = fork();
	if (!child) {
		count = 0;
		op(id, 0, 3, SEM_UNDO);
		op(id, 1, 5, SEM_UNDO);
		setval(id, 0, 9);
		_exit(0);
	}
	waitpid(child, NULL, 0);
	printf("a copy adds 3 to the first to be undone, 5 to the second to be undone, sets the first to 9, and ends: %s\n", all(id, 2));
	setval(id, 0, 0);
	child = fork();
	if (!child) {
		count = 0;
		op(id, 0, 3, SEM_UNDO);
		op(id, 1, 5, SEM_UNDO);
		setval(id, 1, 9);
		_exit(0);
	}
	waitpid(child, NULL, 0);
	printf("the same, setting the second to 9: %s\n", all(id, 2));
	setval(id, 1, 0);
	child = fork();
	if (!child) {
		count = 0;
		op(id, 0, 3, SEM_UNDO);
		op(id, 1, 5, SEM_UNDO);
		op(id, 0, -3, SEM_UNDO);
		op(id, 0, 2, SEM_UNDO);
		setval(id, 1, 9);
		_exit(0);
	}
	waitpid(child, NULL, 0);
	printf("adds 3 to the first, 5 to the second, takes the 3, adds 2 to the first, all to be undone, sets the second to 9, and ends: %s\n", all(id, 2));
	semctl(id, 0, IPC_RMID);

	// By a key.
	key_t key = 0x5b000000 | (getpid() & 0xffffff);
	int k = kept(semget(key, 4, IPC_CREAT | IPC_EXCL | 0640));
	printf("made by a key: %s; made again to be the only: %s; found: %d; found asking to make it: %d; found of no counters: %d; of fewer: %d; of more: %s; of fewer than none: %s\n", k >= 0 ? "done" : strerror(errno),
	       said(semget(key, 4, IPC_CREAT | IPC_EXCL | 0640)), semget(key, 4, 0) == k, semget(key, 4, IPC_CREAT | 0640) == k, semget(key, 0, 0) == k, semget(key, 2, 0) == k, said(semget(key, 5, 0)), said(semget(key, -1, 0)));
	printf("found with the mode it has: %d; with less: %d; with the group's more (0660): %d; with the owner's more (0740): %s; with more counters and the owner's more: %s; to be the only, with the owner's more: %s\n", semget(key, 0, 0640) == k,
	       semget(key, 0, 0400) == k, semget(key, 0, 0660) == k, said(semget(key, 0, 0740)), said(semget(key, 9, 0740)), said(semget(key, 0, IPC_CREAT | IPC_EXCL | 0740)));
	printf("a key nothing has: %s; of no counters, to be made: %s; of fewer than none: %s; of 87382: %s\n", said(semget(key + 1, 1, 0600)), said(semget(key + 1, 0, IPC_CREAT | 0600)), said(semget(key + 1, -1, IPC_CREAT | 0600)),
	       said(semget(key + 1, 87382, IPC_CREAT | 0600)));
	struct semid_ds d;
	arg.buf = &d;
	semctl(k, 0, IPC_STAT, arg);
	printf("it says its key: %d\n", d.sem_perm._key == key);
	printf("removed: %s; its key then finds: %s\n", said(semctl(k, 0, IPC_RMID)), said(semget(key, 0, 0)));

	// Its mode and owner changed.
	id = kept(semget(IPC_PRIVATE, 1, IPC_CREAT | 0600));
	arg.buf = &d;
	semctl(id, 0, IPC_STAT, arg);
	d.sem_perm.mode = 07400;
	d.sem_nsems = 9;
	d.sem_perm.cuid = 12345;
	printf("its mode set to 7400: %s\n", said(semctl(id, 0, IPC_SET, arg)));
	stat_("then", id);
	printf("read: %d; set: %s; all set: %s; added to: %s; none awaited: %s\n", val(id, 0), said(setval(id, 0, 1)), said(semctl(id, 0, SETALL, (union semun){.array = three})), said(op(id, 0, 1, 0)), said(op(id, 0, 0, IPC_NOWAIT)));
	d.sem_perm.mode = 0200;
	semctl(id, 0, IPC_SET, arg);
	struct semid_ds e;
	printf("with a mode of 200: said of: %s; read: %s; all read: %s; who waits: %s %s; who changed it: %s; set: %s; added to: %s; none awaited: %s\n", said(semctl(id, 0, IPC_STAT, (union semun){.buf = &e})), said(val(id, 0)),
	       said(semctl(id, 0, GETALL, (union semun){.array = three})), said(semctl(id, 0, GETNCNT)), said(semctl(id, 0, GETZCNT)), said(semctl(id, 0, GETPID) == getpid() ? 0 : semctl(id, 0, GETPID)), said(setval(id, 0, 0)), said(op(id, 0, 1, 0)),
	       said(op(id, 0, 0, IPC_NOWAIT)));
	d.sem_perm.mode = 0600;
	d.sem_perm.uid = 12345;
	d.sem_perm.gid = 54321;
	printf("given to another user and group, by the one who made it: %s\n", said(semctl(id, 0, IPC_SET, arg)));
	semctl(id, 0, IPC_STAT, (union semun){.buf = &e});
	printf("it then says the owner %d and group %d, and who made it is still the user: %d; read: %d; removed: %s\n", e.sem_perm.uid, e.sem_perm.gid, e.sem_perm.cuid == getuid(), val(id, 0), said(semctl(id, 0, IPC_RMID)));
	return 0;
}
