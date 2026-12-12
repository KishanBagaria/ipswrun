// Extended knote records retain a vnode's saved mask separately from
// pending events. Timer records express deadlines and intervals in ticks.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/event.h>
#include <unistd.h>

extern int __proc_info(int, int, int, uint64_t, void *, int);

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

static struct note record(int q, int filter, int id) {
	struct note v;
	memset(&v, 0xff, sizeof v);
	if (__proc_info(3, getpid(), 9, q, &v, sizeof v) != 1 || v.filter != filter || v.ident != id ||
	    v.qos || v.xflags || v.data || v.ext[2] || v.ext[3] || v.reserved[0] || v.reserved[1]) exit(2);
	return v;
}

static void vnode(const char *label, int q, int fd) {
	struct note v = record(q, EVFILT_VNODE, fd);
	printf("%s flags %x udata %llu pending %x ext %llu %llu saved %llu mask %x status %x\n",
	       label, v.flags, v.udata, v.fflags, v.ext[0], v.ext[1], v.saved, v.savedflags, v.status);
}

static void timer(const char *label, int q, int flags, int units, int64_t data, uint64_t leeway) {
	struct kevent64_s c = {.ident = 42, .filter = EVFILT_TIMER, .flags = flags, .fflags = units,
	                       .data = data, .udata = 67, .ext = {33, leeway}};
	uint64_t before = mach_absolute_time();
	if (kevent64(q, &c, 1, NULL, 0, 0, NULL)) exit(3);
	uint64_t after = mach_absolute_time();
	struct note v = record(q, EVFILT_TIMER, 42);
	int valid;
	if (units & NOTE_ABSOLUTE)
		valid = v.ext[0] == (units & NOTE_MACHTIME ? data : 0);
	else if (data < 0)
		valid = v.ext[0] == 0;
	else
		valid = v.ext[0] >= before + v.saved && v.ext[0] <= after + v.saved;
	printf("%s flags %x mask %x status %x saved %llu leeway %llu deadline %d\n",
	       label, v.flags, v.savedflags, v.status, v.saved, v.ext[1], valid);
}

int main(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/procnotes.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	int fd = mkstemp(path), q = kqueue();
	struct kevent64_s c = {.ident = fd, .filter = EVFILT_VNODE, .flags = EV_ADD | EV_CLEAR,
	                       .fflags = NOTE_WRITE | NOTE_DELETE, .data = 44, .udata = 11, .ext = {33, 55}};
	if (fd < 0 || q < 0 || kevent64(q, &c, 1, NULL, 0, 0, NULL)) return 4;
	vnode("vnode", q, fd);
	if (write(fd, "x", 1) != 1) return 5;
	vnode("write", q, fd);
	c.fflags = NOTE_DELETE;
	c.data = 80;
	c.udata = 22;
	c.ext[1] = 90;
	if (kevent64(q, &c, 1, NULL, 0, 0, NULL)) return 6;
	vnode("change", q, fd);
	if (unlink(path)) return 7;
	vnode("unlink", q, fd);
	if (kevent64(q, NULL, 0, &c, 1, 1, NULL) != 1) return 8;
	vnode("drain", q, fd);
	close(fd);
	timer("relative", q, EV_ADD, NOTE_LEEWAY, 5000, 100);
	timer("rearm", q, EV_ENABLE, NOTE_USECONDS, 2500000, 20);
	timer("ticks", q, EV_ADD, NOTE_MACHTIME | NOTE_LEEWAY, 48000001, 123);
	timer("negative", q, EV_ADD | EV_DISABLE, 0, -1, 10);
	close(q);
	q = kqueue();
	timer("once", q, EV_ADD | EV_ONESHOT, NOTE_SECONDS, 4, 0);
	close(q);
	q = kqueue();
	timer("absolute", q, EV_ADD, NOTE_ABSOLUTE | NOTE_MACHTIME, mach_absolute_time() + 96000001, 0);
	c = (struct kevent64_s){.ident = 42, .filter = EVFILT_TIMER, .flags = EV_ADD, .data = 5000};
	errno = 0;
	int result = kevent64(q, &c, 1, NULL, 0, 0, NULL);
	printf("change absolute %d errno %d\n", result, errno);
	timer("past", q, EV_ADD, NOTE_ABSOLUTE | NOTE_SECONDS, time(NULL) - 1, 0);
	if (kevent64(q, NULL, 0, &c, 1, 1, NULL) != 1) return 9;
	printf("remaining %d\n", __proc_info(3, getpid(), 9, q, NULL, 0));
	return close(q);
}
