// register_uexc_handler is present on a Mac even though the public
// syscall table lists enosys. Pass no usable handler.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static volatile sig_atomic_t count;
static void trap(int signo) { count++; }

static void probe(const char *what, unsigned long arg) {
	errno = 0;
	int r = syscall(519, arg, arg, arg, arg, arg, arg, arg);
	printf("%s %d errno %d SIGSYS %d\n", what, r, errno, count);
}

int main(void) {
	signal(SIGSYS, trap);
	probe("null", 0);
	probe("one", 1);
	probe("invalid", ~0ul);
	return 0;
}
