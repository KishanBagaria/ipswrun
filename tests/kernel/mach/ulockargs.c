// Check wait and wake flag validation, operand width, and timeout errors.
#include <errno.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"
enum { no_errno = 0x01000000, deadline = 0x02000000 };
static uint64_t word = 7;

static int call(int n, unsigned op, void *addr, uint64_t value, uint64_t timeout) {
	errno = 0;
	int r = syscall(n, op, addr, value, timeout, 0);
	return r == -1 && errno ? errno : r;
}

static void check(const char *label, unsigned op, void *addr) {
	printf("%s: %d %d %d %d\n", label, call(515, op, addr, 8, 1000),
	       call(544, op | no_errno, addr, 8, 1000000),
	       call(516, op, addr, 0, 0), call(516, op | no_errno, addr, 0, 0));
}

int main(void) {
	for (int i = 0; i <= 7; i++) {
		char label[16];
		snprintf(label, sizeof label, "op %d", i);
		check(label, i, &word);
	}
	check("null", 1, NULL);
	check("unaligned", 1, (char *)&word + 1);
	check("half", 5, (char *)&word + 4);
	check("unmapped", 1, (void *)4096);
	check("unmapped shared", 3, (void *)4096);
	check("all", 0x101, &word);
	check("target", 0x201, &word);
	check("both", 0x301, &word);
	check("owner", 0x401, &word);
	check("unfair target", 0x202, &word);
	check("unfair owner", 0x402, &word);
	check("unknown", 0x80000001, &word);
	check("spin", 0x40001, &word);
	check("deadline", deadline | 1, &word);
	printf("high bits: %d %d\n", call(515, 1, &word, 0x100000007, 1000),
	       call(544, 5, &word, 0x100000007, 1000000));
	printf("expired: %d %d\n", call(544, deadline | 1, &word, 7, 1),
	       call(544, deadline | no_errno | 1, &word, 7, 1));
	uint32_t self = pthread_mach_thread_np(pthread_self()), invalid = 0, dead = ~0u;
	printf("unfair: %d %d %d\n", call(515, 2, &self, self, 1000),
	       call(515, 2, &invalid, invalid, 1000), call(515, 2, &dead, dead, 1000));
	return 0;
}
