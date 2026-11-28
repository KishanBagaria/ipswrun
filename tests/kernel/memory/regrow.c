// A large block of malloc's grown a little at a time, then at once, with another large block
// had beside it afterwards: what was in it stays, and nothing else comes to lie on it. On
// macOS 27 this is mach_vm_reallocate growing memory where it is, and memory placed anywhere
// after has to keep clear of it. It prints the same natively on a Mac as under ipswrun.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static size_t check(unsigned char *q, size_t n) { size_t bad = 0; for (size_t i = 0; i < n; i++) bad += q[i] != (unsigned char)(i * 7); return bad; }
int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	size_t n = 0x20c000 - 64;
	unsigned char *p = malloc(n);
	for (size_t i = 0; i < n; i++) p[i] = (unsigned char)(i * 7);
	size_t bad = 0;
	for (int round = 0; round < 70; round++) {
		size_t was = n;
		n += 0x4000;
		p = realloc(p, n);
		bad += check(p, was);
		for (size_t i = was; i < n; i++) p[i] = (unsigned char)(i * 7);
	}
	printf("grown a page at a time 70 times: %zu wrong\n", bad);
	size_t was = n;
	n = 0x624000 - 64;
	p = realloc(p, n);
	printf("then to twice that: %zu wrong", check(p, was));
	for (size_t i = was; i < n; i++) p[i] = (unsigned char)(i * 7);
	printf(", and all of it written: %zu wrong\n", check(p, n));
	void *other = malloc(0x210000 - 64);
	memset(other, 1, 0x210000 - 64);
	printf("another large block beside it: %zu wrong in the first\n", check(p, n));
	free(p); free(other);
	return 0;
}
