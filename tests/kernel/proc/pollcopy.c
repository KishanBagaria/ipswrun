// Observe a blocked poll via SB_KNOTE before changing its input buffer.
#include "socketinfo.h"
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>

static struct pollfd *entry;
static int pair[2], mode, before, attached;
static pthread_t caller;

static int watched(void) {
	struct record r = get(3, pair[0]);
	return !!(r.receive.flags & 0x40);
}

static void *change(void *unused) {
	for (int i = 0; !watched(); i++) {
		if (i == 1000) exit(3);
		usleep(1000);
	}
	before = entry->revents;
	*entry = (struct pollfd){-1, POLLOUT, 77};
	if (mode >= 3 && mprotect(entry, getpagesize(), mode == 3 ? PROT_NONE : PROT_READ)) exit(4);
	attached = watched();
	if (mode == 2) {
		if (pthread_kill(caller, SIGUSR1)) exit(5);
	} else if (mode != 1 && mode != 4 && write(pair[1], "x", 1) != 1) exit(6);
	return NULL;
}

static int file;
static char path[1024], other[1024];

static void *modify(void *unused) {
	for (int i = 0; !watched(); i++) {
		if (i == 1000) exit(15);
		usleep(1000);
	}
	switch (mode) {
	case 0: if (write(file, "z", 1) != 1) exit(16); break;
	case 1: if (fchmod(file, 0640)) exit(17); break;
	case 2: if (link(path, other)) exit(18); break;
	case 3: if (ftruncate(file, 32)) exit(19); break;
	case 4: if (write(file, "w", 1) != 1) exit(20); break;
	}
	return NULL;
}

static void vnode(void) {
	snprintf(path, sizeof path, "%s/pollcopy.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	file = mkstemp(path);
	snprintf(other, sizeof other, "%s.link", path);
	if (file < 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) exit(21);
	for (mode = 0; mode < 5; mode++) {
		struct pollfd a[] = {{pair[0], POLLIN, 0}, {file, 0x1e00, 0}};
		pthread_t t;
		if (pthread_create(&t, NULL, modify, NULL)) exit(22);
		int n = poll(a, 2, 1500);
		if (pthread_join(t, NULL)) exit(23);
		printf("vnode %d count %d events %x/%x\n", mode, n, a[0].revents, a[1].revents);
	}
	unlink(other);
	unlink(path);
	close(file);
	close(pair[0]);
	close(pair[1]);
}

static void caught(int sig) {}

int main(void) {
	caller = pthread_self();
	signal(SIGUSR1, caught);
	entry = mmap(NULL, getpagesize(), PROT_READ|PROT_WRITE, MAP_ANON|MAP_PRIVATE, -1, 0);
	if (entry == MAP_FAILED) return 7;
	for (mode = 0; mode < 6; mode++) {
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 8;
		*entry = (struct pollfd){pair[0], POLLIN, 55};
		pthread_t t;
		if (pthread_create(&t, NULL, change, NULL)) return 9;
		int n = poll(entry, 1, (mode == 1 || mode == 4) ? 150 : 2000);
		int err = n < 0 ? errno : 0;
		if (pthread_join(t, NULL)) return 10;
		if (mprotect(entry, getpagesize(), PROT_READ|PROT_WRITE)) return 11;
		printf("case %d before %d watch %d/%d poll %d errno %d original %d events %d/%d\n",
		    mode, before, attached, watched(), n, err, entry->fd == pair[0], entry->events, entry->revents);
		close(pair[0]);
		close(pair[1]);
	}
	// The same fd may occur more than once. Read and write filters
	// independently report to the last entry that registered each.
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) || write(pair[1], "y", 1) != 1) return 14;
	short masks[] = {0, POLLIN, POLLOUT, POLLIN|POLLOUT, POLLRDNORM, POLLHUP};
	for (int i = 0; i < 6; i++) {
		struct pollfd a[] = {{pair[0], POLLIN|POLLOUT, 99}, {pair[0], masks[i], 99},
		    {123456, 0, 99}, {123456, POLLIN, 99}, {123456, POLLIN, 99}};
		int n = poll(a, 5, 0);
		printf("duplicate %d count %d events %x/%x/%x/%x/%x\n", masks[i], n,
		    a[0].revents, a[1].revents, a[2].revents, a[3].revents, a[4].revents);
	}
	close(pair[1]);
	*entry = (struct pollfd){pair[0], POLLHUP, 0};
	int ready = poll(entry, 1, 0);
	printf("hangup %d events %x\n", ready, entry->revents);
	close(pair[0]);
	vnode();
	struct rlimit lim;
	if (getrlimit(RLIMIT_NOFILE, &lim)) return 12;
	lim.rlim_cur = 64;
	if (setrlimit(RLIMIT_NOFILE, &lim)) return 13;
	static struct pollfd fds[10241];
	memset(fds, -1, sizeof fds);
	int counts[] = {64, 65, 1024, 1025, 10240, 10241};
	for (int i = 0; i < 6; i++) {
		int n = poll(fds, counts[i], 0);
		printf("count %d poll %d errno %d\n", counts[i], n, n < 0 ? errno : 0);
	}
	return 0;
}
