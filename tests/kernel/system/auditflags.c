// Read session flags, then check copyin and size errors. Never provide
// A_SETSFLAGS with a valid eight-byte input on the host or in the guest.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static int ask(int cmd, void *data, int size) {
	return syscall(351, cmd, data, size) == -1 ? errno : 0;
}

int main(void) {
	uint64_t before[2] = {0}, after = 0;
	int r = ask(39, before, 8);
	printf("get %d short %d long %d\n", r, ask(39, before, 4), ask(39, before, 16));
	printf("set short %d long %d\n", ask(40, before, 4), ask(40, before, 16));
	printf("null short %d exact %d large %d\n", ask(40, NULL, 4), ask(40, NULL, 8), ask(40, NULL, 57));
	r = ask(39, &after, 8);
	printf("get again %d unchanged %d\n", r, before[0] == after);
	return 0;
}
