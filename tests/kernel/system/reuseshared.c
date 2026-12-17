// MADV_FREE_REUSABLE and MADV_FREE_REUSE of anonymous memory that mappings share: a memory
// entry's, vm_remap's, VM_INHERIT_SHARE's or, on a Mac, System V's. The pages are the shared
// object's, so each mapping that has them, in this process or another, moves them between the
// internal and reusable ledgers, and one that touches them later counts them reusable, even when
// they were made reusable before they were shared. And a private file mapping and an IOSurface's
// memory, which are advised without effect.
#include <CoreFoundation/CoreFoundation.h>
#include <IOSurface/IOSurfaceRef.h>
#include <TargetConditionals.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>

#define N 4
static size_t pg;

struct snap {
	int64_t internal, reusable, footprint;
};
static struct snap snap(void) {
	task_vm_info_data_t vm;
	mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
	if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vm, &count)) exit(90);
	return (struct snap){vm.internal, vm.reusable, vm.phys_footprint};
}
static char *delta(char *out, struct snap a, struct snap b) {
	sprintf(out, "internal %+lld reusable %+lld footprint %+lld", (b.internal - a.internal) / (int64_t)pg,
	    (b.reusable - a.reusable) / (int64_t)pg, (b.footprint - a.footprint) / (int64_t)pg);
	return out;
}
static int tag(volatile char *p) {
	vm_address_t addr = (vm_address_t)p;
	vm_size_t size;
	natural_t depth = 0;
	vm_region_submap_info_data_64_t info;
	mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
	if (vm_region_recurse_64(mach_task_self(), &addr, &size, &depth, (vm_region_recurse_info_t)&info, &count)) return -1;
	return info.user_tag;
}
static char *contents(char *out, volatile char *p) {
	for (int i = 0; i < N; i++) out[i] = '0' + p[i * pg];
	out[N] = 0;
	return out;
}
static volatile char *untouched(int t) {
	vm_address_t a = 0;
	if (vm_allocate(mach_task_self(), &a, N * pg, VM_FLAGS_ANYWHERE | VM_MAKE_TAG(t))) exit(91);
	return (volatile char *)a;
}
static volatile char *heap(int t) {
	volatile char *p = untouched(t);
	for (int i = 0; i < N; i++) p[i * pg] = i + 1;
	return p;
}
#define STEP(what, code) \
	do { \
		char d_[128]; \
		struct snap s0_ = snap(); \
		code; \
		printf("  %s: %s\n", what, delta(d_, s0_, snap())); \
	} while (0)
// reusable says what a step did to the reusable ledger alone.
#define REUSABLE(what, code) \
	do { \
		struct snap s0_ = snap(); \
		code; \
		printf("  %s: reusable %+lld\n", what, (snap().reusable - s0_.reusable) / (int64_t)pg); \
	} while (0)
static mach_port_t entry(volatile char *p) {
	memory_object_size_t size = N * pg;
	mach_port_t port;
	if (mach_make_memory_entry_64(mach_task_self(), &size, (memory_object_offset_t)p,
	        VM_PROT_READ | VM_PROT_WRITE | MAP_MEM_VM_SHARE, &port, MACH_PORT_NULL)) exit(92);
	return port;
}
static volatile char *mapped(mach_port_t port) {
	vm_address_t b = 0;
	if (vm_map(mach_task_self(), &b, N * pg, 0, VM_FLAGS_ANYWHERE, port, 0, 0, VM_PROT_READ | VM_PROT_WRITE,
	        VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_DEFAULT)) exit(93);
	return (volatile char *)b;
}

// advise says what one advice did to the ledgers, the contents through a and b, and a's tag.
static void advise(const char *what, volatile char *a, volatile char *b, int advice) {
	char d[128], ca[N + 1], cb[N + 1];
	struct snap s0 = snap();
	int r = madvise((void *)a, N * pg, advice);
	struct snap s1 = snap();
	printf("  %s %d: %s; %s%s%s; tag %d\n", what, r, delta(d, s0, s1), contents(ca, a), b ? " and " : "",
	    b ? contents(cb, b) : "", tag(a));
}

int main(void) {
	pg = getpagesize();
	char d[128];
	printf("page %zu\n", pg);
	{
		// Only the pages touched are made reusable, and a mapping that touches one of them later
		// counts that page alone.
		volatile char *a = untouched(2), *b;
		a[0] = 1;
		b = mapped(entry(a));
		printf("memory entry, one page touched\n");
		REUSABLE("reusable", madvise((void *)a, N * pg, MADV_FREE_REUSABLE));
		REUSABLE("its first page touched again", (void)b[0]);
		REUSABLE("its second page touched", (void)b[pg]);
		REUSABLE("reuse", madvise((void *)a, N * pg, MADV_FREE_REUSE));
	}
	{
		// Untouched memory of the process's own, which has nothing to make reusable.
		volatile char *a = untouched(2);
		printf("untouched\n");
		REUSABLE("reusable", madvise((void *)a, N * pg, MADV_FREE_REUSABLE));
	}
	for (int t = 2; t <= 3; t++) {
		volatile char *a = heap(t);
		mach_port_t port = entry(a);
		volatile char *b = mapped(port);
		(void)b[0], (void)b[pg], (void)b[2 * pg], (void)b[3 * pg];
		printf("memory entry, tag %d, mapped again\n", t);
		advise("can reuse", a, b, MADV_CAN_REUSE);
		advise("reusable", a, b, MADV_FREE_REUSABLE);
		advise("reusable again", a, b, MADV_FREE_REUSABLE);
		advise("can reuse", a, b, MADV_CAN_REUSE);
		advise("reuse", a, b, MADV_FREE_REUSE);
		advise("reuse again", a, b, MADV_FREE_REUSE);
	}
	{
		volatile char *a = heap(2);
		mach_port_t port = entry(a);
		volatile char *b = mapped(port);
		(void)b[0];
		vm_deallocate(mach_task_self(), (vm_address_t)b, N * pg);
		printf("memory entry, its mapping gone\n");
		advise("reusable", a, NULL, MADV_FREE_REUSABLE);
		advise("reuse", a, NULL, MADV_FREE_REUSE);
		mach_port_deallocate(mach_task_self(), port);
		printf("memory entry, its port gone too\n");
		advise("reusable", a, NULL, MADV_FREE_REUSABLE);
		// A mapping made of reusable pages counts them reusable when it touches them.
		port = entry(a);
		b = mapped(port);
		struct snap s0 = snap();
		for (int i = 0; i < N; i++) (void)b[i * pg];
		printf("  mapped and touched: %s\n", delta(d, s0, snap()));
		advise("reuse", a, b, MADV_FREE_REUSE);
	}
	{
		volatile char *a = heap(2);
		vm_address_t b = 0;
		vm_prot_t cur, most;
		if (vm_remap(mach_task_self(), &b, N * pg, 0, VM_FLAGS_ANYWHERE, mach_task_self(), (vm_address_t)a,
		        FALSE, &cur, &most, VM_INHERIT_DEFAULT)) return 1;
		for (int i = 0; i < N; i++) (void)((volatile char *)b)[i * pg];
		printf("vm_remap\n");
		advise("reusable", a, (volatile char *)b, MADV_FREE_REUSABLE);
		advise("reuse", a, (volatile char *)b, MADV_FREE_REUSE);
	}
	{
		// Both have the pages when the parent makes them reusable.
		volatile char *a = heap(0);
		if (minherit((void *)a, N * pg, VM_INHERIT_SHARE)) return 2;
		for (int i = 0; i < N; i++) (void)a[i * pg];
		int down[2], up[2];
		if (pipe(down) || pipe(up)) return 3;
		pid_t child = fork();
		if (child < 0) return 4;
		if (child == 0) {
			close(down[1]), close(up[0]);
			char c, line[256];
			for (int i = 0; i < N; i++) (void)a[i * pg];
			struct snap s0 = snap(), s1;
			if (write(up[1], "\n", 1) != 1) _exit(1);
			while (read(down[0], &c, 1) == 1) {
				s1 = snap();
				int n = snprintf(line, sizeof line, "  child: %s\n", delta(d, s0, s1));
				s0 = s1;
				if (write(up[1], line, n) != n) _exit(1);
			}
			_exit(0);
		}
		close(down[0]), close(up[1]);
		char line[512];
		int n;
		if (read(up[0], line, 1) != 1) return 5;
		printf("VM_INHERIT_SHARE, tag 0, a child has it\n");
		for (int i = 0; i < 2; i++) {
			if (i == 0) advise("reusable", a, NULL, MADV_FREE_REUSABLE);
			else advise("reuse", a, NULL, MADV_FREE_REUSE);
			if (write(down[1], "x", 1) != 1) return 6;
			if ((n = read(up[0], line, sizeof line - 1)) <= 0) return 7;
			line[n] = 0;
			fputs(line, stdout);
		}
		close(down[1]);
		waitpid(child, NULL, 0);
	}
	{
		// Pages made reusable before they are shared stay so, and a mapping that touches them
		// counts them reusable.
		volatile char *a = heap(2), *b;
		printf("memory entry of reusable memory\n");
		advise("reusable", a, NULL, MADV_FREE_REUSABLE);
		STEP("mapped", b = mapped(entry(a)));
		STEP("touched", for (int i = 0; i < N; i++) (void)b[i * pg]);
		advise("reuse", a, b, MADV_FREE_REUSE);
	}
	{
		volatile char *a = heap(0);
		printf("VM_INHERIT_SHARE of reusable memory\n");
		advise("reusable", a, NULL, MADV_FREE_REUSABLE);
		STEP("shared", minherit((void *)a, N * pg, VM_INHERIT_SHARE));
		int up[2];
		if (pipe(up)) return 11;
		pid_t child = fork();
		if (child < 0) return 12;
		if (child == 0) {
			char line[256], d[128];
			struct snap s0 = snap();
			for (int i = 0; i < N; i++) (void)a[i * pg];
			struct snap s1 = snap();
			int n = snprintf(line, sizeof line, "  child touched: %s\n", delta(d, s0, s1));
			_exit(write(up[1], line, n) != n);
		}
		close(up[1]);
		char line[256];
		int n = read(up[0], line, sizeof line - 1);
		line[n > 0 ? n : 0] = 0;
		fputs(line, stdout);
		waitpid(child, NULL, 0);
		STEP("touched", for (int i = 0; i < N; i++) (void)a[i * pg]);
		advise("reuse", a, NULL, MADV_FREE_REUSE);
	}
#if TARGET_OS_OSX
	{
		int id = shmget(IPC_PRIVATE, N * pg, IPC_CREAT | 0600);
		volatile char *a = shmat(id, NULL, 0), *b = shmat(id, NULL, 0), *c;
		if (id < 0 || a == (void *)-1 || b == (void *)-1) return 13;
		printf("System V shared memory, attached twice\n");
		STEP("touched", for (int i = 0; i < N; i++) a[i * pg] = i + 1);
		STEP("touched again", for (int i = 0; i < N; i++) (void)b[i * pg]);
		advise("reusable", a, b, MADV_FREE_REUSABLE);
		advise("reuse", a, b, MADV_FREE_REUSE);
		advise("reusable", a, b, MADV_FREE_REUSABLE);
		if ((c = shmat(id, NULL, 0)) == (void *)-1) return 14;
		STEP("attached a third time and touched", for (int i = 0; i < N; i++) (void)c[i * pg]);
		advise("reuse", a, b, MADV_FREE_REUSE);
		shmctl(id, IPC_RMID, NULL);
		shmdt((void *)a), shmdt((void *)b), shmdt((void *)c);
	}
#endif
	{
		int32_t width = 256, height = N * pg / (256 * 4), bytes = 4, format = 'BGRA';
		CFMutableDictionaryRef props = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		CFStringRef keys[] = {kIOSurfaceWidth, kIOSurfaceHeight, kIOSurfaceBytesPerElement, kIOSurfacePixelFormat};
		int32_t values[] = {width, height, bytes, format};
		for (int i = 0; i < 4; i++) {
			CFNumberRef n = CFNumberCreate(NULL, kCFNumberSInt32Type, &values[i]);
			CFDictionarySetValue(props, keys[i], n);
			CFRelease(n);
		}
		IOSurfaceRef surface = IOSurfaceCreate(props);
		if (!surface || IOSurfaceLock(surface, 0, NULL)) return 15;
		volatile char *a = IOSurfaceGetBaseAddress(surface);
		for (int i = 0; i < N; i++) a[i * pg] = i + 1;
		printf("IOSurface, touched\n");
		for (int i = 0; i < 2; i++) {
			char d[128], ca[N + 1];
			struct snap s0 = snap();
			int r = madvise((void *)a, N * pg, i ? MADV_FREE_REUSE : MADV_FREE_REUSABLE);
			printf("  %s %d: %s; %s\n", i ? "reuse" : "reusable", r, delta(d, s0, snap()), contents(ca, a));
		}
		IOSurfaceUnlock(surface, 0, NULL);
		CFRelease(surface);
		CFRelease(props);
	}
	{
		char path[1024];
		const char *tmp = getenv("TMPDIR");
		snprintf(path, sizeof path, "%s/reuseshared.XXXXXX", tmp && *tmp ? tmp : "/tmp");
		int fd = mkstemp(path);
		if (fd < 0 || unlink(path) || ftruncate(fd, N * pg)) return 8;
		for (int i = 0; i < N; i++)
			if (pwrite(fd, (char[]){i + 1}, 1, i * pg) != 1) return 9;
		for (int written = 0; written < 2; written++) {
			volatile char *p = mmap(NULL, N * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
			if (p == MAP_FAILED) return 10;
			for (int i = 0; i < N; i++)
				if (written) p[i * pg] = 5 + i;
				else (void)p[i * pg];
			printf("private file mapping, %s\n", written ? "written" : "read");
			advise("reusable", p, NULL, MADV_FREE_REUSABLE);
			advise("reuse", p, NULL, MADV_FREE_REUSE);
			munmap((void *)p, N * pg);
		}
	}
	return 0;
}
