// proc_info reports the retained knote even between dispatch, close,
// deferred deletion and delivery of the final event.
#include <errno.h>
#include <mach/mach.h>
#include <sys/socket.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/event.h>
#include <unistd.h>

extern int __proc_info(int, int, int, uint64_t, void *, int);
extern int kevent_qos(int, const void *, int, void *, int, void *, size_t *, unsigned);

struct note {
	uint64_t ident;
	int16_t filter;
	uint16_t flags;
	uint32_t qos;
	uint64_t udata;
	uint32_t fflags, xflags;
	int64_t data;
	uint64_t ext[4], saved;
	uint32_t status, savedflags;
	uint64_t reserved[2];
};
_Static_assert(sizeof(struct note) == 104, "kevent_extinfo");

static int query(int q, int flavor, void *out, int size) {
	int n = __proc_info(3, getpid(), flavor, q, out, size);
	return n < 0 ? -errno : n;
}

#define D2 (EV_DISPATCH | 0x100)
static void inspect(int q, const char *label) {
	struct note k = {0};
	int n = query(q, 9, &k, sizeof k);
	printf("%s %d", label, n);
	if (n == 1) {
		printf(" flags%x qos%x ff%x data%llu saved%x status%x ext%llu", k.flags,
		       k.qos, k.fflags, k.saved, k.savedflags, k.status, k.ext[0]);
		if (k.filter == EVFILT_MACHPORT) printf(" other%llu,%llu,%llu", k.ext[1], k.ext[2], k.ext[3]);
		if (k.data || k.xflags || k.reserved[0] || k.reserved[1]) exit(2);
	}
	printf("\n");
}

static void change(int q, struct note k, const char *label) {
	struct note out = {0};
	int n = kevent_qos(q, &k, 1, &out, 1, NULL, NULL, 3);
	if (n != 0) printf("change %d %lld\n", n, n < 0 ? (long long)errno : out.data);
	inspect(q, label);
}

static void take(int q) {
	struct note out = {0};
	int n = kevent_qos(q, NULL, 0, &out, 1, NULL, NULL, 1);
	printf("take %d %x %x\n", n, out.flags, out.qos);
	inspect(q, "after");
}

int main(void) {
	int filters[] = {EVFILT_USER, EVFILT_SIGNAL, EVFILT_PROC, EVFILT_FS};
	signal(SIGUSR1, SIG_IGN);
	for (int i = 0; i < 4; i++) {
		int q = kqueue();
		struct note k = {.filter=filters[i], .flags=EV_ADD|D2, .udata=99,
		                 .data=33, .qos=0x2100, .ext={25}};
		switch (k.filter) {
		case EVFILT_USER: k.fflags=NOTE_TRIGGER|5; break;
		case EVFILT_SIGNAL: k.ident=SIGUSR1; break;
		case EVFILT_PROC: k.ident=getpid(); k.fflags=NOTE_EXIT; break;
		case EVFILT_FS: k.fflags=3; break;
		}
		change(q, k, "add");
		if (k.filter == EVFILT_SIGNAL) {
			kill(getpid(), SIGUSR1);
			inspect(q, "signaled");
		}
		if (i < 2) {
			take(q);
			k.flags = EV_DELETE|D2;
			change(q, k, "delete");
			k.flags = EV_ENABLE|D2;
			change(q, k, "enable");
			take(q);
		}
		close(q);
	}
	for (int i = 0; i < 5; i++) {
		char path[1024];
		snprintf(path, sizeof path, "%s/knstatus.XXXXXX", getenv("TMPDIR") ?: "/tmp");
		int q = kqueue(), fd = mkstemp(path);
		if (fd < 0 || unlink(path)) return 3;
		struct note k = {.filter=EVFILT_VNODE, .ident=fd, .fflags=NOTE_WRITE,
		                 .flags=EV_ADD|D2|EV_VANISHED, .udata=99, .data=17, .qos=0x800};
		if (i == 1) k.flags |= EV_DISABLE;
		change(q, k, "watch");
		if (i >= 2) {
			if (write(fd,"x",1) != 1) return 4;
			inspect(q, "posted");
			take(q);
			if (i == 4) {
				k.flags = EV_ENABLE|D2;
				change(q, k, "rearm");
				k.flags = EV_DISABLE|D2;
				change(q, k, "disable");
			}
			if (i == 3) {
				if (write(fd,"y",1) != 1) return 5;
				inspect(q, "again");
			}
			k.flags = EV_DELETE|D2;
			change(q, k, "delete");
		}
		close(fd);
		inspect(q, "closed");
		k.flags = EV_ENABLE|D2;
		if (i != 0) change(q, k, "enable");
		take(q);
		if (i < 2) {
			change(q, k, "enable");
			take(q);
		}
		close(q);
	}

	int gate[2];
	if (pipe(gate)) return 6;
	pid_t child = fork();
	if (child < 0) return 7;
	if (child == 0) {
		char b;
		close(gate[1]);
		read(gate[0], &b, 1);
		_exit(9);
	}
	close(gate[0]);
	int q = kqueue();
	struct note k = {.filter=EVFILT_PROC, .flags=EV_ADD, .ident=child,
	                 .fflags=NOTE_EXIT|NOTE_EXITSTATUS, .data=44};
	change(q, k, "child");
	close(gate[1]);
	if (waitpid(child, NULL, 0) != child) return 8;
	inspect(q, "exited");
	take(q);
	close(q);

	mach_port_t port;
	if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port)) return 9;
	q = kqueue();
	k = (struct note){.filter=EVFILT_MACHPORT, .ident=port, .flags=EV_ADD,
	                  .data=5, .ext={0,0,7,8}};
	change(q, k, "mach");
	mach_msg_header_t msg = {.msgh_bits=MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0),
	                         .msgh_remote_port=port, .msgh_id=43};
	if (mach_msg(&msg, MACH_SEND_MSG, sizeof msg, 0, 0, 0, 0)) return 10;
	inspect(q, "sent");
	take(q);
	close(q);
	if (mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1)) return 12;
	int pair[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 11;
	q = kqueue();
	k = (struct note){.filter=EVFILT_EXCEPT, .ident=pair[0], .flags=EV_ADD,
	                  .fflags=NOTE_OOB, .data=51};
	change(q, k, "except");
	close(q);
	close(pair[0]);
	close(pair[1]);
}
