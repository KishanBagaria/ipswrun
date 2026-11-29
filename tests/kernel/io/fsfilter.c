// EVFILT_FS: a kqueue's watch of the file systems themselves (a mount, an unmount, a volume low
// on room), which many of an iPhone's daemons ask for as they start: what asking answers, of
// any number and any kinds of change, and that nothing waits where nothing is mounted. It prints
// the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <unistd.h>
static void one(const char *what, unsigned long ident, unsigned short flags, unsigned fflags) {
	int kq = kqueue(); struct kevent ch, ev; struct timespec z = {0, 0};
	EV_SET(&ch, ident, EVFILT_FS, flags, fflags, 0, 0);
	int r = kevent(kq, &ch, 1, 0, 0, &z); int e = errno;
	printf("%s: %s", what, r < 0 ? strerror(e) : "0");
	EV_SET(&ch, ident, EVFILT_FS, flags | EV_RECEIPT, fflags, 0, 0);
	r = kevent(kq, &ch, 1, &ev, 1, &z);
	if (r == 1) printf("; its receipt: flags %x data %ld", ev.flags, (long)ev.data);
	r = kevent(kq, 0, 0, &ev, 1, &z);
	printf("; then %d waiting", r); if (r == 1) printf(" (flags %x fflags %x data %ld ident %lu)", ev.flags, ev.fflags, (long)ev.data, (unsigned long)ev.ident);
	printf("\n"); close(kq);
}
int main(void) {
	setvbuf(stdout, 0, _IONBF, 0);
	one("asked of nothing in particular", 0, EV_ADD, 0);
	one("with every kind of change", 0, EV_ADD, 0xffffffff);
	one("mounts and unmounts", 0, EV_ADD, VQ_MOUNT | VQ_UNMOUNT);
	one("a volume low on room", 0, EV_ADD, VQ_LOWDISK | VQ_VERYLOWDISK);
	one("told once what is new", 0, EV_ADD | EV_CLEAR, VQ_MOUNT | VQ_UNMOUNT | VQ_UPDATE);
	one("of the number 5", 5, EV_ADD, VQ_MOUNT);
	one("of the number 1", 1, EV_ADD, VQ_MOUNT);
	one("only once", 0, EV_ADD | EV_ONESHOT, VQ_MOUNT);
	one("taken away when it is not there", 0, EV_DELETE, 0);
	one("disabled", 0, EV_ADD | EV_DISABLE, VQ_MOUNT);
	{ int kq = kqueue(); struct kevent ch[2], ev; struct timespec z = {0, 0};
	  EV_SET(&ch[0], 0, EVFILT_FS, EV_ADD, VQ_MOUNT, 0, 0); EV_SET(&ch[1], 0, EVFILT_FS, EV_ADD, VQ_UNMOUNT, 0, 0);
	  int r = kevent(kq, ch, 2, 0, 0, &z); printf("asked twice in one kqueue: %s; ", r < 0 ? strerror(errno) : "0");
	  EV_SET(&ch[0], 0, EVFILT_FS, EV_DELETE, 0, 0, 0); r = kevent(kq, ch, 1, 0, 0, &z); printf("taken away: %s; again: ", r < 0 ? strerror(errno) : "0");
	  r = kevent(kq, ch, 1, 0, 0, &z); printf("%s\n", r < 0 ? strerror(errno) : "0"); (void)ev; }
	return 0;
}
