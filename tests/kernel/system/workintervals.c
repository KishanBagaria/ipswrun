// Work intervals as a user's program run by hand has them (work_interval_ctl): which it may
// make, and what one that is made then answers. Each kind is made in a process of its own, as
// a process makes the interval of an application's drawing once. One that others can join is
// a port: it is asked its flags, named, joined, told of, left and let go of. One that is not
// is the thread's own at once. It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

struct made {
	uint64_t id;
	uint32_t port, flags;
};

static long work(unsigned op, uint64_t id, void *arg, size_t len) { return syscall(499, op, id, arg, len); }

static const char *said(long r) {
	static char text[8][48];
	static int next;
	char *t = text[next++ & 7];
	if (r < 0)
		snprintf(t, 48, "%s", strerror(errno));
	else
		snprintf(t, 48, "%ld", r);
	return t;
}

static long told(uint64_t id) { return work(3, id, (uint64_t[5]){1, 2, 3, 4, 0}, 40); }

static struct made shared;

static void *other(void *unused) {
	printf("another thread: tells of it unjoined %s", said(told(shared.id)));
	printf(", joins %s", said(work(5, shared.port, 0, 0)));
	printf(", tells of it %s", said(told(shared.id)));
	printf(", names it %s\n", said(work(10, shared.port, "x", 32)));
	return unused;
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	uint32_t flags[] = {0, 1, 2, 3, 4, 5, 6, 7, 0xf, 0x17, 0x1f, 0x27, 0x47, 0x87, 0x107, 0x207,
		0x10000001, 0x10000007, 0x1000000f, 0x1000001f, 0x20000000, 0x20000001, 0x20000007,
		0x30000000, 0x30000001, 0x30000002, 0x30000003, 0x30000005, 0x30000007, 0x30000021,
		0x40000001, 0x40000007, 0x70000007, 0xf0000007};
	for (unsigned i = 0; i < sizeof flags / sizeof *flags; i++) {
		pid_t child = fork();
		if (child) {
			int status;
			waitpid(child, &status, 0);
			if (status)
				printf(" (ended %#x)\n", status);
			continue;
		}
		struct made m = {0, 0, flags[i]};
		long r = work(4, 0, &m, sizeof m);
		printf("made with flags %#x: %s", flags[i], said(r));
		if (r == 0 && m.port) {
			mach_port_type_t type = 0;
			mach_port_type(mach_task_self(), m.port, &type);
			struct made got = {7, 7, 7};
			printf("; a number, a right of type %#x and flags %#x; its flags %s:", type, m.flags, said(work(9, m.port, &got, sizeof got)));
			printf(" number %llu, port %s, flags %#x", got.id, got.port == m.port ? "the same" : "another", got.flags);
			printf("; named %s", said(work(10, m.port, "probe", 32)));
			printf("; joined %s", said(work(5, m.port, 0, 0)));
			printf("; named then %s", said(work(10, m.port, "probe", 32)));
			printf("; joined again %s", said(work(5, m.port, 0, 0)));
			printf("; told of %s, by another number %s", said(told(m.id)), said(told(m.id + 1)));
			printf("; ended %s, again %s", said(work(2, m.id, 0, 0)), said(work(2, m.id, 0, 0)));
			printf("; its flags then %s", said(work(9, m.port, &got, sizeof got)));
			printf("; the right let go %d, its flags %s", mach_port_deallocate(mach_task_self(), m.port), said(work(9, m.port, &got, sizeof got)));
		} else if (r == 0) {
			printf("; a number, no port and flags %#x", m.flags);
			printf("; a second %s", said(work(4, 0, &(struct made){0, 0, flags[i]}, 16)));
			printf("; one to join beside it %s", said(work(4, 0, &(struct made){0, 0, 1}, 16)));
			printf("; told of %s", said(told(m.id)));
			printf("; ended %s, again %s", said(work(2, m.id, 0, 0)), said(work(2, m.id, 0, 0)));
		}
		printf("\n");
		_exit(0);
	}

	// An application's drawing: one for a process, ever.
	struct made a = {0, 0, 0x30000001}, b = {0, 0, 0x30000001};
	printf("an application's drawing: %s", said(work(4, 0, &a, 16)));
	printf(", a second %s", said(work(4, 0, &b, 16)));
	printf(", one that is the thread's own %s", said(work(4, 0, &(struct made){0, 0, 0x30000000}, 16)));
	printf(", with the first let go (%d) %s\n", mach_port_deallocate(mach_task_self(), a.port), said(work(4, 0, &b, 16)));

	// Two that anybody makes: their numbers, and a thread in one at a time.
	struct made u = {0, 0, 7}, v = {0, 0, 7}, w = {77, 99, 7};
	printf("anybody's: %s, another %s, their numbers %lld apart", said(work(4, 0, &u, 16)), said(work(4, 0, &v, 16)), v.id - u.id);
	printf("; made with a number beside %s", said(work(4, 5, &u, 16)));
	printf("; made with a number and a port in its record %s, the number %s, the port %s\n", said(work(4, 0, &w, 16)), w.id == 77 ? "kept" : "new", w.port == 99 ? "kept" : "new");
	printf("joined the first %s, the second %s; told of the first %s, of the second %s", said(work(5, u.port, 0, 0)), said(work(5, v.port, 0, 0)), said(told(u.id)), said(told(v.id)));
	printf("; ended the first %s, the second %s; left with none %s\n", said(work(2, u.id, 0, 0)), said(work(2, v.id, 0, 0)), said(work(5, 0, 0, 0)));
	shared = u;
	pthread_t t;
	pthread_create(&t, 0, other, 0);
	pthread_join(t, 0);

	// Told of in too few bytes, in more, with every flag, and of an interval that ends before it starts.
	work(5, v.port, 0, 0);
	uint64_t n[6] = {1, 2, 3, 4, 0, 0};
	printf("told of in 39 bytes %s, in 48 %s", said(work(3, v.id, n, 39)), said(work(3, v.id, n, 48)));
	n[4] = ~0ull;
	printf(", with every flag %s", said(work(3, v.id, n, 40)));
	n[0] = 9, n[1] = 1, n[2] = 0, n[3] = 0;
	printf(", ending before it starts %s\n", said(work(3, v.id, n, 40)));

	// A port that is no work interval, and the rights to one.
	struct made got;
	printf("the task: its flags %s, joined %s, named %s; a work interval's flags in 15 bytes %s; no port's flags %s\n", said(work(9, mach_task_self(), &got, 16)), said(work(5, mach_task_self(), 0, 0)), said(work(10, mach_task_self(), "x", 32)), said(work(9, v.port, &got, 15)), said(work(9, 0, &got, 16)));
	mach_port_urefs_t refs = 0;
	mach_port_get_refs(mach_task_self(), v.port, MACH_PORT_RIGHT_SEND, &refs);
	printf("rights to send held: %u", refs);
	printf("; one more %d", mach_port_mod_refs(mach_task_self(), v.port, MACH_PORT_RIGHT_SEND, 1));
	mach_port_get_refs(mach_task_self(), v.port, MACH_PORT_RIGHT_SEND, &refs);
	printf(", then %u\n", refs);
	return 0;
}
