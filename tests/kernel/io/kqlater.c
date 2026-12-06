// A note of libdispatch's kind (EV_DISPATCH with EV_UDATA_SPECIFIC) taken away while its event is
// out: a kqueue keeps it, answers EINPROGRESS, and lets it go with one last event when it is
// enabled. Of a signal's note; and what is the same of one that is only EV_DISPATCH. Of a file's
// note the same, and kept so through its descriptor's close.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <unistd.h>
struct kq_qos { uint64_t ident; int16_t filter; uint16_t flags; int32_t qos; uint64_t udata; uint32_t fflags, xflags; int64_t data; uint64_t ext[4]; };
int kevent_qos(int, const struct kq_qos *, int, struct kq_qos *, int, void *, size_t *, unsigned);
#define D2 (EV_DISPATCH | 0x100)
static int kq;
static void change(const char *what, int filter, uint64_t ident, uint16_t flags, uint64_t udata) {
	struct kq_qos c = {.ident = ident, .filter = filter, .flags = flags, .udata = udata}, out[4];
	memset(out, 0, sizeof out);
	int n = kevent_qos(kq, &c, 1, out, 4, NULL, NULL, 0x1 /* immediate */ | 0x2 /* error events */);
	printf("%s: %d", what, n);
	if (n < 0) printf(" errno %d", errno);
	for (int i = 0; i < n; i++) printf(" [filter %d ident %llu flags %#x data %lld udata %#llx]", out[i].filter, out[i].ident, out[i].flags, out[i].data, out[i].udata);
	printf("\n");
}
static void take(const char *what) {
	struct kq_qos out[4];
	memset(out, 0, sizeof out);
	int n = kevent_qos(kq, NULL, 0, out, 4, NULL, NULL, 0x1);
	printf("%s: %d", what, n);
	for (int i = 0; i < n; i++) printf(" [filter %d ident %llu flags %#x data %lld udata %#llx]", out[i].filter, out[i].ident, out[i].flags, out[i].data, out[i].udata);
	printf("\n");
}
int main(void) {
	signal(SIGUSR1, SIG_IGN);
	kq = kqueue();
	change("added", EVFILT_SIGNAL, SIGUSR1, EV_ADD | EV_ENABLE | D2, 0x77);
	change("taken away before any event", EVFILT_SIGNAL, SIGUSR1, EV_DELETE | D2, 0x77);
	change("taken away again", EVFILT_SIGNAL, SIGUSR1, EV_DELETE | D2, 0x77);
	change("added", EVFILT_SIGNAL, SIGUSR1, EV_ADD | EV_ENABLE | D2, 0x77);
	kill(getpid(), SIGUSR1);
	change("taken away with its event waiting", EVFILT_SIGNAL, SIGUSR1, EV_DELETE | D2, 0x77);
	take("events then");
	change("added", EVFILT_SIGNAL, SIGUSR1, EV_ADD | EV_ENABLE | D2, 0x77);
	kill(getpid(), SIGUSR1);
	take("its event");
	take("events again");
	change("taken away with its event out", EVFILT_SIGNAL, SIGUSR1, EV_DELETE | D2, 0x77);
	take("events then");
	change("taken away once more", EVFILT_SIGNAL, SIGUSR1, EV_DELETE | D2, 0x77);
	kill(getpid(), SIGUSR1);
	take("events after another signal");
	change("enabled", EVFILT_SIGNAL, SIGUSR1, EV_ENABLE | D2, 0x77);
	take("events then");
	change("taken away after that", EVFILT_SIGNAL, SIGUSR1, EV_DELETE | D2, 0x77);
	// The same, taken away and enabled at once.
	change("added", EVFILT_SIGNAL, SIGUSR1, EV_ADD | EV_ENABLE | D2, 0x77);
	kill(getpid(), SIGUSR1);
	take("its event");
	change("taken away and enabled with its event out", EVFILT_SIGNAL, SIGUSR1, EV_DELETE | EV_ENABLE | D2, 0x77);
	take("events then");
	change("taken away after that", EVFILT_SIGNAL, SIGUSR1, EV_DELETE | D2, 0x77);
	// With no EV_UDATA_SPECIFIC: only EV_DISPATCH.
	change("added, dispatch only", EVFILT_SIGNAL, SIGUSR1, EV_ADD | EV_ENABLE | EV_DISPATCH, 0x77);
	kill(getpid(), SIGUSR1);
	take("its event");
	change("taken away with its event out", EVFILT_SIGNAL, SIGUSR1, EV_DELETE, 0x77);
	change("taken away again", EVFILT_SIGNAL, SIGUSR1, EV_DELETE, 0x77);
	// One that is to happen once: it too is kept when its event is out.
	change("added, once", EVFILT_SIGNAL, SIGUSR1, EV_ADD | EV_ENABLE | EV_ONESHOT | D2, 0x77);
	kill(getpid(), SIGUSR1);
	take("its event");
	kill(getpid(), SIGUSR1);
	take("events after another signal");
	change("taken away with its event out", EVFILT_SIGNAL, SIGUSR1, EV_DELETE | D2, 0x77);
	change("enabled", EVFILT_SIGNAL, SIGUSR1, EV_ENABLE | D2, 0x77);
	take("events then");
	change("taken away after that", EVFILT_SIGNAL, SIGUSR1, EV_DELETE | D2, 0x77);
	change("added, once", EVFILT_SIGNAL, SIGUSR1, EV_ADD | EV_ENABLE | EV_ONESHOT | D2, 0x77);
	kill(getpid(), SIGUSR1);
	take("its event");
	change("enabled with its event out", EVFILT_SIGNAL, SIGUSR1, EV_ENABLE | D2, 0x77);
	take("events then");
	change("taken away after that", EVFILT_SIGNAL, SIGUSR1, EV_DELETE | D2, 0x77);
	change("added, once", EVFILT_SIGNAL, SIGUSR1, EV_ADD | EV_ENABLE | EV_ONESHOT | D2, 0x77);
	kill(getpid(), SIGUSR1);
	take("its event");
	change("added again with its event out", EVFILT_SIGNAL, SIGUSR1, EV_ADD | EV_ENABLE | EV_ONESHOT | D2, 0x77);
	take("events then");
	change("taken away and enabled", EVFILT_SIGNAL, SIGUSR1, EV_DELETE | EV_ENABLE | D2, 0x77);
	change("added, once and no more", EVFILT_SIGNAL, SIGUSR1, EV_ADD | EV_ENABLE | EV_ONESHOT, 0x77);
	kill(getpid(), SIGUSR1);
	take("its event");
	change("taken away with its event out", EVFILT_SIGNAL, SIGUSR1, EV_DELETE, 0x77);
	// A file's note, which asks to be told when its descriptor goes (EV_VANISHED), as libdispatch's do.
	char name[256];
	snprintf(name, sizeof name, "%s/kqlater.%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", getpid());
	int fd = open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
	unlink(name);
	struct kq_qos v = {.ident = fd, .filter = EVFILT_VNODE, .flags = EV_ADD | EV_ENABLE | EV_CLEAR | EV_VANISHED | D2, .fflags = NOTE_WRITE, .udata = 0x88}, out[4];
	printf("file watched: %d\n", kevent_qos(kq, &v, 1, out, 4, NULL, NULL, 0x3));
	write(fd, "x", 1);
	take("its event");
	change("taken away with its event out", EVFILT_VNODE, fd, EV_DELETE | EV_CLEAR | D2, 0x88);
	close(fd);
	take("events after its descriptor is closed");
	change("enabled", EVFILT_VNODE, fd, EV_ENABLE | D2, 0x88);
	take("events then");
	change("taken away after that", EVFILT_VNODE, fd, EV_DELETE | D2, 0x88);
	return 0;
}
