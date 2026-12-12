// Legacy kevent64 flag filtering, before and after descriptor lookup.
// No work-queue events are registered.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/event.h>
#include <unistd.h>

enum { immediate = KEVENT_FLAG_IMMEDIATE, errors = KEVENT_FLAG_ERROR_EVENTS,
    stack_data = 8, workq = 0x20, workloop = 0x400, must_exist = 0x20000, must_not_exist = 0x40000 };

static int ask(int fd, unsigned flags, int room, const struct timespec *ts) {
	struct kevent64_s event;
	int n = kevent64(fd, NULL, 0, &event, room, flags, ts);
	return n < 0 ? -errno : n;
}

int main(void) {
	int kq = kqueue();
	if (kq < 0) return 1;
	struct timespec zero = {0}, negative = {-1, 0}, large = {INT32_MAX + 1LL, 0};
	struct timespec bad = {0, -1}, edge = {0, 1000000000}, over = {0, 1000000001};
	const struct timespec *fault = (void *)1;
	unsigned flags[] = {0, 1, 2, 3, 4, stack_data, 0x10, 0x40, 0x80, 0x100, 0x200, workloop,
	    0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0x10000, must_exist, must_not_exist, 0x80000,
	    0x80000000, UINT32_MAX};
	for (int i = 0; i < sizeof flags / sizeof *flags; i++)
		printf("flags %#x queue %d missing %d\n", flags[i], ask(kq, flags[i], 1, &zero), ask(-1, flags[i], 1, &zero));
	printf("seconds negative %d large %d nanos negative %d edge %d over %d\n",
	    ask(kq, 0, 0, &negative), ask(kq, 0, 0, &large), ask(kq, 0, 0, &bad),
	    ask(kq, 0, 0, &edge), ask(kq, 0, 0, &over));
	printf("timeout bad fd %d fault %d immediate %d errors %d id %d\n",
	    ask(-1, 0, 0, &bad), ask(-1, 0, 0, fault), ask(kq, immediate, 1, fault),
	    ask(kq, errors, 1, fault), ask(kq, must_exist, 1, fault));
	printf("negative changes %d events %d\n", kevent64(kq, NULL, -1, NULL, 0, 0, NULL),
	    ask(kq, immediate, -1, NULL));

	// Unknown and stack flags leave a real user event deliverable.
	struct kevent64_s change = {.ident = 11, .filter = EVFILT_USER, .flags = EV_ADD | EV_ONESHOT, .fflags = NOTE_TRIGGER};
	unsigned ignored = 0x80000000 | stack_data | 4;
	int add = kevent64(kq, &change, 1, NULL, 0, ignored, NULL);
	int held = ask(kq, ignored | errors, 1, &zero);
	int got = ask(kq, ignored | immediate, 1, NULL);
	printf("add %d errors %d event %d remaining %d\n", add, held, got, ask(kq, immediate, 1, NULL));
	close(kq);

	printf("workq events %d bad time %d workloop %d\n", ask(-1, workq, 1, &zero),
	    ask(-1, workq, 1, fault), ask(-1, workq | workloop, 0, NULL));
	printf("workq no events %d errors %d ignored fd %d\n", ask(-1, workq, 0, NULL),
	    ask(-1, workq | errors, 1, NULL), ask(99999, workq | errors, 1, NULL));
	return 0;
}
