// Validate Mach-O encryption commands without requesting decryption of any file.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static void check(const char *name, uintptr_t start, size_t size, uint64_t id) {
	errno = 0;
	int result = syscall(489, start, size, id, 0, 0);
	printf("%s: %d errno %d\n", name, result, errno);
}

int main(void) {
	uintptr_t page = getpagesize();
	uintptr_t last = UINTPTR_MAX - page + 1;
	check("empty command", 0, 0, 0);
	check("unaligned", 1, page, 0);
	check("empty unaligned", 1, 0, 0);
	check("partial", page, 1, 0);
	check("high bits", page, page, 1ULL << 32);
	check("last empty", last, 0, 0);
	check("last partial", last, 1, 0);
	check("overflow", last, page, 0);
	check("unknown ID", 0, 0, 3);
	check("missing app", last, 0, 1);
	check("missing model", last, 0, 2);
	check("missing pager", last, 0, 16);
	check("empty app", 0, 0, 1);
	check("empty model", 0, 0, 2);
	return 0;
}
