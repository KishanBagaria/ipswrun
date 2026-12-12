// IOService::matchInternal tests for a property even if its value is false.
// Use a boot resource and an absent key, without publishing anything.
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <stdio.h>

CFMutableDictionaryRef IOServiceMatching(const char *);
mach_port_t IOServiceGetMatchingService(mach_port_t, CFDictionaryRef);
kern_return_t IOObjectRelease(mach_port_t);

static int matches(CFStringRef name, int all) {
	CFMutableDictionaryRef d = IOServiceMatching("IOResources");
	if (all) CFDictionarySetValue(d, CFSTR("IOMatchAll"), kCFBooleanTrue);
	CFDictionarySetValue(d, CFSTR("IOPropertyExistsMatch"), name);
	mach_port_t service = IOServiceGetMatchingService(MACH_PORT_NULL, d);
	if (service) IOObjectRelease(service);
	return !!service;
}

int main(void) {
	for (int all = 0; all <= 1; all++)
		printf("all %d absent %d present %d\n", all,
		    matches(CFSTR("ipswrun.absent"), all), matches(CFSTR("IOKit"), all));
	return 0;
}
