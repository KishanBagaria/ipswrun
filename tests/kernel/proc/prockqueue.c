// proc_pidfdinfo reports ready events in kq_stat and registered notes in
// the private extended flavor. Its count includes records that did not fit.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

static void info(const char *label, int q) {
	uint32_t b[43] = {0};
	b[42] = 12345;
	int n = query(q, 7, b, sizeof b);
	if (b[42] != 12345) exit(1);
	printf("%s bytes %d flags %x status %x type %d mode %o ready %u block %u state %x notes %d\n",
	       label, n, b[0], b[1], b[4], b[7], b[28], b[32], b[40], query(q, 9, NULL, 0));
}

static void notes(int q, int room) {
	struct note b[6];
	memset(b, 0xff, sizeof b);
	int n = query(q, 9, b, room * sizeof *b);
	printf("count %d", n);
	int i = 0;
	for (; i < n && i < room; i++) {
		struct note *k = b+i;
		printf(" [%llu %d %x %llx %llu %x %x]", k->ident, k->filter, k->flags,
		       k->udata, k->saved, k->status, k->savedflags);
		if (k->qos || k->fflags || k->xflags || k->data || k->reserved[0] || k->reserved[1]) exit(2);
	}
	printf(" boundary %d\n", b[i].ident == UINT64_MAX);
}

int main(void) {
	int q = kqueue(), ends[2];
	if (q < 0 || pipe(ends)) return 3;
	info("workq", -1);
	info("new", q);
	uint8_t out[256];
	for (int i = 7; i <= 10; i++) {
		int sizes[] = {168, 160, 104, 56};
		int size = sizes[i-7];
		printf("flavor %d short %d exact %d pipe %d invalid %d\n", i,
		       query(q, i, out, size-1), query(q, i, out, size),
		       query(ends[0], i, out, size), query(-2, i, out, size));
	}
	struct kevent k;
	EV_SET(&k, 21, EVFILT_USER, EV_ADD | EV_CLEAR, NOTE_FFCOPY | 5, 33, (void *)0x1122);
	if (kevent(q, &k, 1, NULL, 0, NULL)) return 4;
	info("added", q);
	notes(q, 5);
	EV_SET(&k, 21, EVFILT_USER, 0, NOTE_TRIGGER, 42, (void *)0x3344);
	if (kevent(q, &k, 1, NULL, 0, NULL)) return 4;
	EV_SET(&k, 2, EVFILT_USER, EV_ADD | EV_DISABLE | EV_ONESHOT, NOTE_TRIGGER | 7, 35, (void *)0x5566);
	if (kevent(q, &k, 1, NULL, 0, NULL)) return 4;
	EV_SET(&k, ends[0], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, (void *)0x7788);
	if (kevent(q, &k, 1, NULL, 0, NULL)) return 4;
	EV_SET(&k, ends[0], EVFILT_READ, EV_ENABLE, NOTE_LOWAT, 1, (void *)0x8899);
	if (kevent(q, &k, 1, NULL, 0, NULL)) return 4;
	EV_SET(&k, 85, EVFILT_USER, EV_ADD, 0, 0, (void *)0x9900);
	if (kevent(q, &k, 1, NULL, 0, NULL)) return 4;
	info("triggered", q);
	notes(q, 5);
	if (write(ends[1], "x", 1) != 1) return 5;
	info("pipe ready", q);
	notes(q, 1);
	printf("null %d extended %d\n", query(q, 7, NULL, 168), query(q, 9, NULL, 104));
	if (kevent(q, NULL, 0, &k, 1, NULL) != 1) return 6;
	info("after one", q);
	notes(q, 5);
	int copy = dup(q);
	info("shared", q);
	info("copy", copy);
	close(copy);
	close(q);
	close(ends[0]);
	close(ends[1]);
	q = kqueue();
	if (kevent64(q, NULL, 0, NULL, 0, 0, NULL)) return 7;
	info("64", q);
	close(q);
	q = kqueue();
	if (kevent_qos(q, NULL, 0, NULL, 0, NULL, NULL, 1)) return 8;
	info("qos", q);
	close(q);
	if (kevent_qos(-1, NULL, 0, NULL, 0, NULL, NULL, 0x21)) return 9;
	info("workq after", -1);
	return 0;
}
