// Trigger requests from an ordinary user and transfer guidelines on an unconstrained network.
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include <uuid/uuid.h>

static void ask(const char *what, int number, const void *address, size_t size) {
	int r = syscall(number, address, size);
	if (r < 0) printf("%s: errno %d\n", what, errno);
	else printf("%s: %d\n", what, r);
}

int main(void) {
	uuid_t name = {0};
	ask("trigger null", 490, NULL, 16);
	ask("trigger null short", 490, NULL, 0);
	ask("trigger short", 490, name, 15);
	ask("trigger long", 490, name, 17);
	ask("trigger wide", 490, name, (1ULL << 32) + 16);
	ask("trigger fault", 490, (void *)1, 16);
	ask("trigger empty", 490, name, 16);
	uuid_generate(name);
	ask("trigger unknown", 490, name, 16);

	struct { uint64_t bytes; uint32_t flags, unused; } q = {0};
	ask("guideline null", 525, NULL, 16);
	ask("guideline short", 525, &q, 15);
	ask("guideline long", 525, &q, 17);
	ask("guideline wide", 525, &q, (1ULL << 32) + 16);
	ask("guideline fault", 525, (void *)1, 16);
	ask("empty", 525, &q, sizeof q);
	q.bytes = 5 * 1024 * 1024 - 1;
	ask("below 5 MiB", 525, &q, sizeof q);
	q.bytes++;
	ask("5 MiB", 525, &q, sizeof q);
	q.flags = 7;
	ask("5 MiB uplink, any network", 525, &q, sizeof q);
	q.bytes = UINT64_MAX;
	q.flags = q.unused = UINT32_MAX;
	ask("largest, all bits set", 525, &q, sizeof q);
	return 0;
}
