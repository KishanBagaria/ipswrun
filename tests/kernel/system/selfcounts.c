// Every thread_selfcounts record begins with hardware counters. Check
// selector and copyout behavior without assuming any particular counts.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static int probe(uint64_t kind, void *buf, uint64_t size) {
	int r = syscall(186, kind, buf, size);
	return r == -1 ? errno : 0;
}

int main(void) {
	static const unsigned char readonly = 42;
	for (int i = 0; i <= 7; i++) {
		unsigned char byte = 42;
		int empty = probe(i, &byte, 0);
		printf("kind %d empty %d sentinel %d null %d bad %d readonly %d\n", i, empty, byte,
		    probe(i, NULL, 0), probe(i, (void *)1, 1), probe(i, (void *)&readonly, 1));
	}
	printf("unknown %d high bits %d\n", probe(UINT32_MAX, NULL, 1), probe((1ull<<32)|1, NULL, 0));
	return 0;
}
