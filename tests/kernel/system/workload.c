// Work intervals given a workload by name (work_interval_ctl's SET_WORKLOAD_ID), as CoreAudio
// does, on a machine whose release has no table of workloads: what the kernel says of one, which
// it takes only of an interval made to have one, before a thread has joined it, and what a second
// name is answered.
#include <errno.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int __work_interval_ctl(uint32_t operation, uint64_t id, void *arg, size_t len);

struct create { uint64_t id; uint32_t port, flags; };
struct workload { uint32_t flags, create; uint64_t name, mask[2]; };

enum { JOINABLE = 1, GROUP = 2, ANYBODYS = 4, AUTO_JOIN = 8, DEFERRED = 0x10, HAS_ID = 0x80, COREAUDIO = 1 << 28 };

static uint32_t make(const char *what, uint32_t flags) {
	struct create c = {0, 0, flags};
	int r = __work_interval_ctl(4, 0, &c, sizeof c);
	printf("%s (%#x): %d errno %d\n", what, flags, r, r ? errno : 0);
	return c.port;
}

static void name(const char *what, uint32_t port, const char *workload, uint32_t flags, uint32_t create) {
	struct workload w = {flags, create, (uintptr_t)workload, {~0ull, ~0ull}};
	int r = __work_interval_ctl(11, port, &w, sizeof w), e = r ? errno : 0;
	printf("  %s: %d errno %d", what, r, e);
	if (!r)
		printf(", flags %#x made %#x name %#llx mask %#llx %#llx", w.flags, w.create, w.name, w.mask[0], w.mask[1]);
	printf("\n");
}

static void join(const char *what, uint32_t port) {
	int r = __work_interval_ctl(5, port, NULL, 0);
	printf("  %s: %d errno %d\n", what, r, r ? errno : 0);
}

int main(void) {
	const char *id = "com.example.ipswrun.workload";
	char long_name[65];
	memset(long_name, 'a', 64);
	long_name[64] = 0;
	const uint32_t audio = JOINABLE | GROUP | ANYBODYS | AUTO_JOIN | DEFERRED | HAS_ID | COREAUDIO;

	uint32_t p = make("CoreAudio's", audio);
	join("joined before it is named", p);
	name("no name", p, NULL, 0, audio);
	name("an empty name", p, "", 0, audio);
	name("a name nowhere", p, (const char *)8, 0, audio);
	name("a name of 64 characters", p, long_name, 0, audio);
	const size_t page = getpagesize();
	char *edge = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	mprotect(edge + page, page, PROT_NONE);
	memset(edge, 'a', page);
	name("64 characters and then no memory", p, edge + page - 64, 0, audio);
	name("63 characters and then no memory", p, edge + page - 63, 0, audio);
	char path_like[65] = "/.nofollow/";
	memset(path_like + 11, 'a', 53);
	name("a name of 64 characters like a path", p, path_like, 0, audio);
	name("another kind", p, id, 0, 0);
	name("named", p, id, 0, COREAUDIO);
	name("named again", p, id, 0xE, audio);
	name("named again of another kind", p, id, 0, 0);
	name("another name", p, "com.example.other", 0, audio);
	join("joined by a thread that is not real-time", p);
	name("named once joined", p, id, 0, audio);
	join("left", 0);
	name("named once left", p, id, 0, audio);

	p = make("CoreAudio's", audio);
	name("named with every flag", p, long_name + 1, ~0u, audio);

	p = make("CoreAudio's", audio);
	char bytes[64];
	memset(bytes, 0xff, 63);
	bytes[63] = 0;
	name("named with 63 bytes of no characters", p, bytes, 0, audio);

	p = make("of no kind", JOINABLE | GROUP | ANYBODYS | HAS_ID);
	name("named with complexity", p, id, 8, 0);
	join("joined", p);
	join("left", 0);

	p = make("not to have a workload", JOINABLE | GROUP | ANYBODYS);
	name("named", p, id, 0, 0);
	name("no interval", mach_task_self(), id, 0, 0);
	struct workload w = {0, 0, (uintptr_t)id, {0, 0}};
	int r = __work_interval_ctl(11, p, &w, 31);
	printf("  31 bytes: %d errno %d\n", r, r ? errno : 0);
	return 0;
}
