// kern.proc selectors and argument counts. Only the caller's PID is
// queried for data. Other requests ask for the buffer size alone.
#include <errno.h>
#include <stdio.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int ask(int kind, int argc, int arg) {
	int mib[] = {CTL_KERN, KERN_PROC, kind, arg, 0};
	size_t bytes = 123;
	return sysctl(mib, 3 + argc, NULL, &bytes, NULL, 0) ? errno : 0;
}

// These nodes are read-only. A nonempty new value is rejected before
// the selector's arguments are checked.
static int readonly(int kind, int argc, size_t size) {
	int mib[] = {CTL_KERN, KERN_PROC, kind, getpid()};
	size_t bytes = 0;
	int value = 0;
	return sysctl(mib, 3 + argc, NULL, &bytes, &value, size) ? errno : 0;
}

int main(void) {
	int pid = getpid();
	printf("node %d\n", ask(0, -1, 0));
	for (int kind = 0; kind <= 8; kind++) {
		printf("kind %d args 0 %d 1 %d 2 %d\n", kind, ask(kind, 0, 0),
		    ask(kind, 1, pid), ask(kind, 2, pid));
	}
	int mib[] = {CTL_KERN, KERN_PROC, 7, pid};
	struct kinfo_proc info = {0};
	size_t bytes = sizeof info;
	int err = sysctl(mib, 4, &info, &bytes, NULL, 0) ? errno : 0;
	printf("lcid zero %d negative %d data %d unchanged %d\n",
	    ask(7, 1, 0), ask(7, 1, -1), err, bytes == sizeof info && info.kp_proc.p_pid == 0);
	printf("readonly pid %d empty %d lcid %d short %d unknown %d\n",
	    readonly(1, 1, sizeof(int)), readonly(1, 1, 0), readonly(7, 1, sizeof(int)),
	    readonly(7, 0, sizeof(int)), readonly(8, 1, sizeof(int)));
	return 0;
}
