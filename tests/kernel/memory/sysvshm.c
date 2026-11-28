// System V shared memory (shmget, shmat, shmdt, shmctl), which a Mac's kernel has and an
// iPhone's is built without: memory with a number, found by a key, put in and taken out of a
// process's addresses, shared with a copy of the process, and kept until it is removed and the
// last has let go. What it says of sizes and counts is the kernel's own limits (4 MB each, 32
// in all, 8 to a process, 16 MB together), so it is to be run on a Mac where nothing else has
// any. It removes all it makes. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGE 16384ul

static int made[64], count;

// kept notes a number, so that all can be removed whatever happens.
static int kept(int id) {
	if (id >= 0 && count < 64)
		made[count++] = id;
	return id;
}

static void sweep(void) {
	for (int i = 0; i < count; i++)
		shmctl(made[i], IPC_RMID, NULL);
}

static void ended(int sig) {
	sweep();
	_exit(100 + sig);
}

static const char *said(long r) {
	static char text[8][64];
	static int next;
	char *t = text[next++ % 8];
	snprintf(t, 64, "%s", r == -1 ? strerror(errno) : "done");
	return t;
}

// mapped says what the memory at a place is.
static const char *mapped(void *at) {
	static char text[4][96];
	static int next;
	char *t = text[next++ % 4];
	mach_vm_address_t a = (mach_vm_address_t)at;
	mach_vm_size_t size = 0;
	vm_region_basic_info_data_64_t info;
	mach_msg_type_number_t n = VM_REGION_BASIC_INFO_COUNT_64;
	mach_port_t object;
	kern_return_t kr = mach_vm_region(mach_task_self(), &a, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &n, &object);
	if (kr || a > (mach_vm_address_t)at)
		snprintf(t, 96, "no memory");
	else
		snprintf(t, 96, "%llu pages used as %d of %d, inherited as %d, shared %d", size / PAGE, info.protection, info.max_protection, info.inheritance, info.shared);
	return t;
}

// stat says what the kernel keeps of one.
static void stat_(const char *when, int id) {
	struct shmid_ds d;
	memset(&d, 0x55, sizeof d);
	if (shmctl(id, IPC_STAT, &d)) {
		printf("%s: %s\n", when, strerror(errno));
		return;
	}
	printf("%s: mode %o, %lu bytes, in %d places; the owner is who made it: %d, and is the user: %d; its group likewise: %d %d; its key is none: %d; made by this process: %d; last used by it: %d, by none: %d; times put in, taken out, "
	       "changed: %d %d %d\n",
	       when, d.shm_perm.mode, (unsigned long)d.shm_segsz, (int)d.shm_nattch, d.shm_perm.uid == d.shm_perm.cuid, d.shm_perm.uid == getuid(), d.shm_perm.gid == d.shm_perm.cgid, d.shm_perm.gid == getgid(),
	       d.shm_perm._key == IPC_PRIVATE, d.shm_cpid == getpid(), d.shm_lpid == getpid(), d.shm_lpid == 0, d.shm_atime != 0, d.shm_dtime != 0, d.shm_ctime != 0);
}

static int places(int id) {
	struct shmid_ds d;
	return shmctl(id, IPC_STAT, &d) ? -1 : (int)d.shm_nattch;
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	atexit(sweep);
	for (int s = 1; s < 32; s++)
		if (s != SIGKILL && s != SIGSTOP && s != SIGCHLD && s != SIGPIPE)
			signal(s, ended);
	signal(SIGPIPE, SIG_IGN);
	printf("the size of what is said of one: %zu\n", sizeof(struct shmid_ds));

	// One made, put in, written, put in again.
	int id = kept(shmget(IPC_PRIVATE, 5000, IPC_CREAT | 0640));
	printf("5000 bytes made: %s\n", id >= 0 ? "done" : strerror(errno));
	stat_("as made", id);
	char *a = shmat(id, NULL, 0);
	printf("put in: %s; at a whole page: %d; %s; it begins with %d and its page ends with %d\n", said((long)a), ((unsigned long)a & (PAGE - 1)) == 0, mapped(a), a[0], a[PAGE - 1]);
	stat_("put in once", id);
	strcpy(a, "written");
	char *b = shmat(id, NULL, 0);
	printf("put in again: %s; at another place: %d; it reads \"%s\"; in %d places\n", said((long)b), a != b, b, places(id));
	char *c = shmat(id, NULL, SHM_RDONLY);
	printf("put in to be read only: %s; %s; it reads \"%s\"; made writable: %s; made to run: %s\n", said((long)c), mapped(c), c, said(mprotect(c, PAGE, PROT_READ | PROT_WRITE)), said(mprotect(c, PAGE, PROT_READ | PROT_EXEC)));
	printf("the first made to run: %s; and then %s\n", said(mprotect(a, PAGE, PROT_READ | PROT_EXEC)), mapped(a));
	printf("made writable again: %s\n", said(mprotect(a, PAGE, PROT_READ | PROT_WRITE)));

	// Taken out.
	printf("taken out by an address inside it: %s; by an address of nothing: %s; by none: %s\n", said(shmdt(a + 100)), said(shmdt((void *)0x7000000000)), said(shmdt(NULL)));
	printf("the second taken out: %s; there is then %s; in %d places; again: %s\n", said(shmdt(b)), mapped(b), places(id), said(shmdt(b)));
	stat_("after one was taken out", id);
	printf("the one to be read taken out: %s; the first: %s; in %d places\n", said(shmdt(c)), said(shmdt(a)), places(id));
	a = shmat(id, NULL, 0);
	printf("put in anew it reads \"%s\"\n", a);
	printf("unmapped by munmap: %s; in %d places; then taken out: %s; in %d places\n", said(munmap(a, PAGE)), places(id), said(shmdt(a)), places(id));

	// Where it is put.
	char *room = mmap(NULL, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	munmap(room, 4 * PAGE);
	a = shmat(id, room + PAGE, 0);
	printf("put where it is asked: %s; there: %d; taken out by the page before it: %s; by the page after: %s\n", said((long)a), a == room + PAGE, said(shmdt(room)), said(shmdt(room + 2 * PAGE)));
	b = shmat(id, room + PAGE, 0);
	printf("put where it is already: %s\n", said((long)b));
	b = shmat(id, room + 2 * PAGE + 100, 0);
	printf("put inside a page: %s\n", said((long)b));
	b = shmat(id, room + 2 * PAGE + 100, SHM_RND);
	printf("the same, rounded: %s; at the page's start: %d\n", said((long)b), b == room + 2 * PAGE);
	printf("put at byte 100 of all addresses, rounded: %s; past the end of them: %s\n", said((long)shmat(id, (void *)100, SHM_RND)), said((long)shmat(id, (void *)0xffffffffffff0000, 0)));
	char *held = mmap(room + 3 * PAGE, PAGE, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0);
	held[0] = 'h';
	c = shmat(id, held, 0);
	printf("put where other memory is: %s; which still reads %c\n", said((long)c), held[0]);
	munmap(held, PAGE);
	printf("put low in all addresses (at 0x4000, at 0xffffc000): %s, %s; at an address with a mark in its top byte: %s; in %d places\n", said((long)shmat(id, (void *)0x4000, 0)), said((long)shmat(id, (void *)0xffffc000, 0)),
	       said((long)shmat(id, (void *)((unsigned long)room | 0x5aul << 56), 0)), places(id));
	printf("both taken out: %s %s\n", said(shmdt(a)), said(shmdt(b)));

	// What else may be done to the memory.
	room = mmap(NULL, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	munmap(room, 4 * PAGE);
	a = shmat(id, room + PAGE, 0);
	printf("with nothing before it, it and what is before made to run: %s; it and what is after: %s\n", said(mprotect(room, 2 * PAGE, PROT_READ | PROT_EXEC)), said(mprotect(room + PAGE, 2 * PAGE, PROT_READ | PROT_EXEC)));
	printf("the most it may be used as set to all: %d; then %s; set to reading: %d; then %s; made writable: %s\n", mach_vm_protect(mach_task_self(), (mach_vm_address_t)a, PAGE, 1, 7), mapped(a),
	       mach_vm_protect(mach_task_self(), (mach_vm_address_t)a, PAGE, 1, 1), mapped(a), said(mprotect(a, PAGE, PROT_READ | PROT_WRITE)));
	shmdt(a);
	a = shmat(id, NULL, SHM_RDONLY);
	mach_vm_address_t again = 0;
	vm_prot_t now = 0, most = 0;
	kern_return_t kr = mach_vm_remap(mach_task_self(), &again, PAGE, 0, VM_FLAGS_ANYWHERE, mach_task_self(), (mach_vm_address_t)a, 0, &now, &most, VM_INHERIT_SHARE);
	printf("one to be read only mapped a second time: %d, as %d of %d; the second is %s; the first %s; the second made writable: %s; it reads \"%s\"; in %d places\n", kr, now, most, mapped((void *)again), mapped(a),
	       said(mprotect((void *)again, PAGE, PROT_READ | PROT_WRITE)), (char *)again, places(id));
	printf("the first taken out: %s; the second still reads \"%s\"\n", said(shmdt(a)), (char *)again);
	munmap((void *)again, PAGE);
	int fresh = kept(shmget(IPC_PRIVATE, 1, IPC_CREAT | 0600));
	a = shmat(fresh, NULL, 0);
	struct shmid_ds before, after;
	shmctl(fresh, IPC_STAT, &before);
	pid_t spawned;
	char *args[] = {"true", NULL};
	extern char **environ;
	int sp = posix_spawn(&spawned, "/usr/bin/true", NULL, NULL, args, environ);
	int st;
	waitpid(spawned, &st, 0);
	shmctl(fresh, IPC_STAT, &after);
	printf("a program started beside the process: %d; in %d places before and %d after; a time it was taken out before and after: %d %d; last used by the process: %d\n", sp, (int)before.shm_nattch, (int)after.shm_nattch, before.shm_dtime != 0,
	       after.shm_dtime != 0, after.shm_lpid == getpid());
	shmdt(a);
	shmctl(fresh, IPC_RMID, NULL);

	// What it is asked wrongly.
	printf("a number there is not, put in: %s; one below nothing: %s; said of: %s; removed: %s\n", said((long)shmat(id + 0x10000, NULL, 0)), said((long)shmat(-1, NULL, 0)), said(shmctl(id + 0x10000, IPC_STAT, (void *)a)), said(shmctl(-1, IPC_RMID, NULL)));
	struct shmid_ds d;
	printf("asked what is not asked of one (99): %s; to be kept in memory (3): %s; said into no memory: %s\n", said(shmctl(id, 99, &d)), said(shmctl(id, 3, &d)), said(shmctl(id, IPC_STAT, (void *)8)));

	// Eight to a process.
	char *at[10];
	int n = 0;
	while (n < 10 && (at[n] = shmat(id, NULL, 0)) != (void *)-1)
		n++;
	printf("put in until no more: %d times, then %s; in %d places\n", n, strerror(errno), places(id));
	for (int i = 0; i < n; i++)
		shmdt(at[i]);
	printf("all taken out: in %d places\n", places(id));

	// A copy of the process, and a program it becomes.
	a = shmat(id, NULL, 0);
	strcpy(a, "parent");
	int told[2], held_[2];
	pipe(told);
	pipe(held_);
	pid_t child = fork();
	if (!child) {
		count = 0; // the parent removes what was made
		close(told[0]);
		close(held_[1]);
		char line[200];
		int len = snprintf(line, sizeof line, "the copy reads \"%s\"; in %d places; %s\n", a, places(id), mapped(a));
		write(told[1], line, len);
		strcpy(a, "copy");
		char *more = shmat(id, NULL, 0);
		len = snprintf(line, sizeof line, "the copy puts it in once more: %s; in %d places; takes the first out: %s; in %d places\n", said((long)more), places(id), said(shmdt(a)), places(id));
		write(told[1], line, len);
		fcntl(told[1], F_SETFD, FD_CLOEXEC);
		dup2(held_[0], 0);
		execl("/bin/cat", "cat", NULL);
		_exit(9);
	}
	close(told[1]);
	close(held_[0]);
	char text[600];
	ssize_t got, all = 0;
	while ((got = read(told[0], text + all, sizeof text - 1 - all)) > 0)
		all += got;
	text[all] = 0;
	printf("%s", text);
	printf("the copy has become another program: in %d places; the parent reads \"%s\", and has %s\n", places(id), a, mapped(a));
	close(held_[1]);
	int status;
	waitpid(child, &status, 0);
	printf("it has ended: in %d places\n", places(id));
	stat_("then", id);

	// Removed while it is in.
	printf("removed while it is in: %s; it still reads \"%s\"; said of: %s; put in again: %s; removed again: %s\n", said(shmctl(id, IPC_RMID, NULL)), a, said(shmctl(id, IPC_STAT, &d)), said((long)shmat(id, NULL, 0)),
	       said(shmctl(id, IPC_RMID, NULL)));
	a[0] = 'P';
	child = fork();
	if (!child) {
		count = 0;
		_exit(a[0] == 'P' ? 0 : 1);
	}
	waitpid(child, &status, 0);
	printf("a copy made then reads it: %d; taken out: %s; there is then %s\n", WIFEXITED(status) && WEXITSTATUS(status) == 0, said(shmdt(a)), mapped(a));
	int next = kept(shmget(IPC_PRIVATE, 1, IPC_CREAT | 0600));
	printf("the next made has the number one turn on: %d; one byte is %s\n", next == id + 0x10000, mapped(a = shmat(next, NULL, 0)));
	stat_("which, put in and not taken out", next);
	child = fork();
	if (!child) {
		count = 0;
		_exit(places(next));
	}
	waitpid(child, &status, 0);
	printf("a copy of the process that ends says it is in %d places, and after it is in %d\n", WEXITSTATUS(status), places(next));
	shmdt(a);
	shmctl(next, IPC_RMID, NULL);

	// By a key.
	key_t key = 0x5a000000 | (getpid() & 0xffffff);
	int k = kept(shmget(key, 2 * PAGE, IPC_CREAT | IPC_EXCL | 0640));
	printf("made by a key: %s; made again to be the only: %s; found: %d; found asking to make it: %d; found of no size: %d; of a smaller: %d; of a larger: %s\n", k >= 0 ? "done" : strerror(errno),
	       said(shmget(key, 2 * PAGE, IPC_CREAT | IPC_EXCL | 0640)), shmget(key, 2 * PAGE, 0) == k, shmget(key, 2 * PAGE, IPC_CREAT | 0640) == k, shmget(key, 0, 0) == k, shmget(key, 100, 0) == k, said(shmget(key, 2 * PAGE + 1, 0)));
	printf("found with the mode it has: %d; with less: %d; with more (0660): %s; with others' (0644): %s; with a larger size and more: %s; to be the only, with more: %s\n", shmget(key, 0, 0640) == k, shmget(key, 0, 0400) == k,
	       said(shmget(key, 0, 0660)), said(shmget(key, 0, 0644)), said(shmget(key, 3 * PAGE, 0666)), said(shmget(key, 0, IPC_CREAT | IPC_EXCL | 0666)));
	printf("a key nothing has: %s; of no size, to be made: %s\n", said(shmget(key + 1, PAGE, 0600)), said(shmget(key + 1, 0, IPC_CREAT | 0600)));
	struct shmid_ds kd;
	shmctl(k, IPC_STAT, &kd);
	printf("it says its key: %d\n", kd.shm_perm._key == key);
	a = shmat(k, NULL, 0);
	printf("removed while in: %s; its key then finds: %s; and makes another: %d\n", said(shmctl(k, IPC_RMID, NULL)), said(shmget(key, 0, 0)), (next = kept(shmget(key, PAGE, IPC_CREAT | IPC_EXCL | 0600))) >= 0 && next != k);
	shmdt(a);
	shmctl(next, IPC_RMID, NULL);

	// Its mode and owner changed.
	id = kept(shmget(IPC_PRIVATE, PAGE, IPC_CREAT | 0600));
	shmctl(id, IPC_STAT, &d);
	d.shm_perm.mode = 07400;
	d.shm_segsz = 1;
	d.shm_perm.cuid = 12345;
	printf("its mode set to 7400: %s\n", said(shmctl(id, IPC_SET, &d)));
	stat_("then", id);
	printf("put in: %s; to be read only: %s\n", said((long)shmat(id, NULL, 0)), said((long)(a = shmat(id, NULL, SHM_RDONLY))));
	shmdt(a);
	d.shm_perm.mode = 0200;
	shmctl(id, IPC_SET, &d);
	printf("with a mode of 200: said of: %s; put in: %s; to be read only: %s\n", said(shmctl(id, IPC_STAT, &kd)), said((long)shmat(id, NULL, 0)), said((long)shmat(id, NULL, SHM_RDONLY)));
	d.shm_perm.mode = 0;
	printf("its mode set to none: %s; said of: %s; set from no memory: %s\n", said(shmctl(id, IPC_SET, &d)), said(shmctl(id, IPC_STAT, &kd)), said(shmctl(id, IPC_SET, (void *)8)));
	d.shm_perm.mode = 0600;
	d.shm_perm.uid = 12345;
	d.shm_perm.gid = 54321;
	printf("given to another user and group, by the one who made it: %s\n", said(shmctl(id, IPC_SET, &d)));
	shmctl(id, IPC_STAT, &kd);
	printf("it then says the owner %d and group %d, and who made it is still the user: %d; put in: %s; given back: %s; removed: %s\n", kd.shm_perm.uid, kd.shm_perm.gid, kd.shm_perm.cuid == getuid(), said((long)(a = shmat(id, NULL, 0))),
	       (d.shm_perm.uid = getuid(), d.shm_perm.gid = getgid(), said(shmctl(id, IPC_SET, &d))), said(shmctl(id, IPC_RMID, NULL)));
	shmdt(a);

	// How large, how many, how much.
	printf("of no size: %s; of 4 MB and a byte: %s; of a size below nothing: %s\n", said(shmget(IPC_PRIVATE, 0, IPC_CREAT | 0600)), said(shmget(IPC_PRIVATE, (4 << 20) + 1, IPC_CREAT | 0600)), said(shmget(IPC_PRIVATE, (size_t)-1, IPC_CREAT | 0600)));
	int big[8];
	for (n = 0; n < 8 && (big[n] = kept(shmget(IPC_PRIVATE, 4 << 20, IPC_CREAT | 0600))) >= 0; n++)
		;
	printf("of 4 MB: %d made, then %s\n", n, strerror(errno));
	a = n ? shmat(big[0], NULL, 0) : (void *)-1;
	if (a != (void *)-1) {
		a[(4 << 20) - 1] = 'z';
		printf("the first, put in, is %s\n", mapped(a));
		shmdt(a);
	}
	printf("with them, one of a byte: %s\n", said(kept(shmget(IPC_PRIVATE, 1, IPC_CREAT | 0600))));
	sweep();
	for (n = 0; n < 40 && kept(shmget(IPC_PRIVATE, 256 << 10, IPC_CREAT | 0600)) >= 0; n++)
		;
	printf("of 256 KB: %d made, then %s\n", n, strerror(errno));
	sweep();
	for (n = 0; n < 40 && kept(shmget(IPC_PRIVATE, (256 << 10) + 1, IPC_CREAT | 0600)) >= 0; n++)
		;
	printf("of 256 KB and a byte: %d made, then %s\n", n, strerror(errno));
	sweep();
	count = 0;
	int small[40];
	for (n = 0; n < 40 && (small[n] = kept(shmget(IPC_PRIVATE, 1, IPC_CREAT | 0600))) >= 0; n++)
		;
	printf("of a byte: %d made, then %s; each number another: ", n, strerror(errno));
	int same = 0;
	for (int i = 0; i < n; i++)
		for (int j = 0; j < i; j++)
			same += small[i] == small[j];
	printf("%d\n", same == 0);
	sweep();
	count = 0;
	id = shmget(IPC_PRIVATE, 1, IPC_CREAT | 0600);
	printf("all removed, one more: %s\n", id >= 0 ? "done" : strerror(errno));
	shmctl(id, IPC_RMID, NULL);
	return 0;
}
