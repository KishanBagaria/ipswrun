// A matching request alone starts the IOResources provider. Exercise
// its dependencies without opening a user client or accessing any keys.
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <stdio.h>

CFMutableDictionaryRef IOServiceMatching(const char *);
mach_port_t IOServiceGetMatchingService(mach_port_t, CFDictionaryRef);
boolean_t IOObjectConformsTo(mach_port_t, const char *);
kern_return_t IOObjectRelease(mach_port_t);

int main(void) {
	const char *name = "AppleKeyStore";
	for (int i = 0; i < 2; i++) {
		mach_port_t service = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching(name));
		printf("lookup %d: found %d, conforms %d\n", i + 1, !!service,
		    service && IOObjectConformsTo(service, name));
		if (service && IOObjectRelease(service)) return 1;
	}
	return 0;
}
