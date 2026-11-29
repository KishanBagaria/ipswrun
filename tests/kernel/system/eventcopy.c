// xpc_copy_event: a process asks launchd for the event of a name in one of its streams, as a
// daemon does of the events its launchd plist gives it. A process launchd did not start has
// none, and is told so. It prints the same natively on a Mac as under ipswrun.
#include <stdio.h>
#include <xpc/xpc.h>

extern xpc_object_t xpc_copy_event(const char *stream, const char *name);

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	static const char *streams[] = {"com.apple.bg.system.task", "com.apple.notifyd.matching", "com.apple.iokit.matching", "a.stream.there.is.not"};
	for (int i = 0; i < 4; i++) {
		xpc_object_t event = xpc_copy_event(streams[i], "com.example.nothing");
		printf("%s: %s\n", streams[i], event ? "an event" : "no event");
	}
	return 0;
}
