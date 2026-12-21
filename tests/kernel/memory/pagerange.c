// pagerange: what mach_vm_page_range_query says of each page of a range, of the kinds of page
// whose answer does not hang on what else the machine has done: memory of no file, touched and
// not (one only read is left out: a Mac says it was written at times, and mostly not), no memory
// at all, a file's page read and written, and code the process has run (the shared cache's is
// left out: which of its pages came in with others is not known); and what it says of counts,
// sizes and places to put them that are no good.
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static void ask(const char *what, const void *addr, mach_vm_size_t size, mach_vm_size_t count) {
	int disp[6];
	for (int i = 0; i < 6; i++) disp[i] = 0x5a5a5a5a;
	mach_vm_size_t n = count;
	kern_return_t kr = mach_vm_page_range_query(mach_task_self(), (mach_vm_address_t)addr, size, (mach_vm_address_t)disp, &n);
	printf("%s: %d, %llu:", what, kr, n);
	for (int i = 0; i < 5; i++) printf(" %x", disp[i]);
	printf("\n");
}

static void edge(const char *what, mach_vm_address_t addr, mach_vm_size_t size, mach_vm_address_t into, mach_vm_size_t count) {
	mach_vm_size_t n = count;
	kern_return_t kr = mach_vm_page_range_query(mach_task_self(), addr, size, into, &n);
	printf("%s: %d, %llu\n", what, kr, n);
}

int main(void) {
	size_t pg = getpagesize();
	char *m = mmap(0, 4 * pg, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	ask("fresh", m, pg, 1);
	m[pg + 9] = 1;
	m[3 * pg] = 0;
	ask("fresh, written, fresh, written with a zero", m, 4 * pg, 4);
	ask("written, eight bytes inside it", m + pg + 100, 8, 1);
	ask("written, eight bytes across it and the next", m + 2 * pg - 4, 8, 2);
	ask("four pages, two asked for", m, 4 * pg, 2);
	ask("two pages, five asked for", m + pg, 2 * pg, 5);
	ask("none asked for", m, 4 * pg, 0);
	ask("no size", m, 0, 3);
	munmap(m + 2 * pg, pg);
	ask("written, unmapped", m + pg, 2 * pg, 2);
	ask("address 0", 0, pg, 1);
	ask("an address past any a process has", (void *)0x7fffffff0000, 2 * pg, 2);
	volatile char c = 0;
	ask("the stack", (const void *)&c, 1, 1);
	char *heap = malloc(64);
	strcpy(heap, "something");
	ask("the heap, in use", heap, 8, 1);
	ask("code the process ran", (void *)main, 1, 1);
	int fd = open("/usr/share/dict/words", O_RDONLY);
	char *f = mmap(0, 4 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	c = f[0];
	f[pg] ^= 1;
	ask("a file's page, read and written", f, 2 * pg, 2);

	edge("a count past what ints there are room for", (mach_vm_address_t)m, pg, (mach_vm_address_t)heap, 1ull << 62);
	edge("a range past the end of all addresses", ~0ull - pg, 2 * pg, (mach_vm_address_t)heap, 1);
	edge("a place that is no memory", (mach_vm_address_t)m, pg, 8, 1);
	// Room for one int of two before memory there is none of.
	char *two = mmap(0, 2 * pg, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	munmap(two + pg, pg);
	int *last = (int *)(two + pg) - 1;
	*last = 0x5a5a5a5a;
	edge("a place with room for one of two", (mach_vm_address_t)m, 2 * pg, (mach_vm_address_t)last, 2);
	printf("the one put: %x\n", *last);
	return 0;
}
