// Selective forced idle. No request here can change a system-wide window
// or another process's policy, even if the probe is run by root.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static void ctl(const char *what, unsigned op, unsigned cls, uint64_t time, int out) {
	uint64_t v = UINT64_MAX;
	int rc = syscall(456, op, cls, time, out == 2 ? (void *)1 : out ? &v : NULL);
	printf("%s: %d/%d %llx\n", what, rc, rc < 0 ? errno : 0, v);
}

static void pidctl(const char *what, unsigned op, int pid, unsigned flags, int out) {
	uint32_t v[2] = {0xfeed, 0xbeef};
	int rc = syscall(457, op, pid, flags, out == 2 ? (void *)1 : out ? v : NULL);
	printf("%s: %d/%d %x %x\n", what, rc, rc < 0 ? errno : 0, v[0], v[1]);
}

int main(void) {
	ctl("unknown", 99, 0, 0, 1);
	ctl("window", 2, 0, 0, 1);
	ctl("window class", 2, 1, 0, 1);
	ctl("window time", 2, 0, 1, 1);
	ctl("window null", 2, 0, 0, 0);
	ctl("set window class", 1, 1, 0, 0);
	ctl("set window output", 1, 0, 0, 1);
	ctl("set window overflow", 1, 0, UINT64_MAX, 0);
	ctl("offtime", 4, 1, 0, 1);
	ctl("offtime zero", 4, 0, 0, 1);
	ctl("offtime last", 4, 17, 0, 1);
	ctl("offtime unknown", 4, ~0u, 0, 1);
	ctl("offtime time", 4, 2, 1, 1);
	ctl("offtime bad address", 4, 2, 0, 2);
	ctl("set offtime output", 3, 1, 1, 1);
	ctl("set offtime invalid", 3, ~0u, 1, 0);
	int self = getpid();
	pidctl("unknown pid op", 99, self, 0, 1);
	pidctl("self", 2, self, 0, 1);
	pidctl("launchd", 2, 1, 0, 1);
	pidctl("kernel", 2, 0, 0, 1);
	pidctl("missing", 2, -1, 0, 1);
	pidctl("bad flags", 2, self, 1, 1);
	pidctl("bad output", 2, self, 0, 2);
	pidctl("set output", 1, self, 1, 1);
	pidctl("set neither", 1, self, 4, 0);
	pidctl("set both", 1, self, 3, 0);
	pidctl("set extra", 1, -1, 7, 0);
	pidctl("set missing", 1, -1, 1, 0);
	pidctl("set managed", 1, self, 1, 0);
	pidctl("after set", 2, self, 0, 1);
	pidctl("unset", 1, self, 2, 0);
	return 0;
}
