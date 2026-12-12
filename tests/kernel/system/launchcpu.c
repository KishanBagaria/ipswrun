// The first task ledger entry tracks CPU time in absolute ticks. Exercise
// PID 1 through synchronous bootstrap requests between the two samples.
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
extern kern_return_t bootstrap_look_up(mach_port_t, const char *, mach_port_t *);

static int64_t cpu(int cmd) {
	int n = 1;
	int64_t v[12] = {0};
	v[cmd == 1 ? 6 : 11] = 123;
	if (syscall(373, cmd, 1, v, &n) || n != 1 || v[0] < 0 || v[0] != v[1] ||
	    v[2] || v[3] != INT64_MAX || v[4] || v[5] <= 0 ||
	    (cmd == 4 && (v[6] != -1 || v[7] || v[8] || v[9] || v[10])) ||
	    v[cmd == 1 ? 6 : 11] != 123) exit(1);
	return v[0];
}

int main(void) {
	int64_t before = cpu(1);
	for (int i = 0; i < 32; i++) {
		mach_port_t port = MACH_PORT_NULL;
		char name[128];
		snprintf(name, sizeof name, "info.ipswrun.missing.%d.%d", getpid(), i);
		if (!bootstrap_look_up(bootstrap_port, name, &port)) return 2;
	}
	printf("launchd CPU increased %d\n", cpu(4) > before);
	return 0;
}
