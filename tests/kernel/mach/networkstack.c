// configd looks up IONetworkStack. Its driver registers for sleep and wake
// as it starts. Hold both send rights to check that a second lookup finds
// the same service, then use the second right after releasing the first.
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <stdio.h>

// IOKit.framework declarations absent from the iOS SDK headers.
typedef char io_name_t[128];
CFMutableDictionaryRef IOServiceMatching(const char *name);
mach_port_t IOServiceGetMatchingService(mach_port_t main, CFDictionaryRef matching);
kern_return_t IOObjectGetClass(mach_port_t object, io_name_t name);
kern_return_t IOObjectRelease(mach_port_t object);

int main(void) {
	mach_port_t first = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("IONetworkStack"));
	mach_port_t second = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("IONetworkStack"));
	printf("found %d and %d, same port %d\n", first != 0, second != 0, first && first == second);
	if (first && IOObjectRelease(first)) return 1;
	if (second) {
		io_name_t name = "";
		kern_return_t result = IOObjectGetClass(second, name);
		printf("class %#x %s\n", result, name);
		if (IOObjectRelease(second)) return 2;
	}
	return 0;
}
