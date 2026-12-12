// Skywalk channel initialization and descriptor validation without a provider.
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include <uuid/uuid.h>

struct ch_init {
	uint32_t version, mode, ring;
	uint16_t port;
	uuid_t instance;
	const void *key;
	uint32_t keylen, reserved, thresholds[4];
	uint64_t guard;
};

static void attempt(const char *what, void *init, size_t size) {
	int r = syscall(510, init, size);
	printf("%s: %d\n", what, r == -1 ? errno : 0);
}

static int operation(int number, uint64_t fd) {
	int r = syscall(number, fd, 0, 0, 0);
	return r == -1 ? errno : 0;
}

int main(void) {
	struct ch_init init = {0};
	unsigned char key[1025] = {0};
	attempt("null", NULL, sizeof init);
	attempt("short", &init, sizeof init - 1);
	attempt("fault", (void *)1, sizeof init);
	attempt("version zero", &init, sizeof init);
	init.version = 1;
	attempt("null UUID", &init, sizeof init);
	uuid_generate(init.instance);
	attempt("unknown instance", &init, sizeof init);
	attempt("extra room", &init, sizeof init + 1);
	attempt("wide size", &init, (1ULL << 32) + sizeof init - 1);
	init.mode = 0x40;
	attempt("event without pool", &init, sizeof init);
	init.mode |= 8;
	attempt("event with pool", &init, sizeof init);
	init.mode = 0;
	init.key = key;
	attempt("key without length", &init, sizeof init);
	init.keylen = 1024;
	attempt("maximum key", &init, sizeof init);
	init.keylen++;
	attempt("long key", &init, sizeof init);
	init.keylen = 1;
	init.key = NULL;
	attempt("length without key", &init, sizeof init);
	init.key = (void *)1;
	attempt("key fault", &init, sizeof init);
	uint64_t ctl[2] = {1, 0};
	int fd = syscall(503, ctl, sizeof ctl);
	if (fd < 0) return 1;
	for (int n = 511; n <= 514; n++) {
		printf("%d missing %d stdout %d controller %d wide %d\n", n,
		    operation(n, -1), operation(n, 1), operation(n, fd), operation(n, (1ULL << 32) + fd));
	}
	return 0;
}
