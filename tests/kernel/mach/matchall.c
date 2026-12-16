// A search of every service with a property, as WindowServer's for HIDServiceSupport, on a
// virtual Mac: it answers (on a Mac, with the services that have the property), and does not
// start the drivers of every device the tree has.
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <stdio.h>

int main(void) {
	CFMutableDictionaryRef match = IOServiceMatching("IOService");
	CFMutableDictionaryRef property = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(property, CFSTR("HIDServiceSupport"), kCFBooleanTrue);
	CFDictionarySetValue(match, CFSTR("IOPropertyMatch"), property);
	CFRelease(property);
	io_iterator_t found;
	kern_return_t kr = IOServiceGetMatchingServices(MACH_PORT_NULL, match, &found);
	printf("search of every service with HIDServiceSupport: %#x\n", kr);
	if (kr == KERN_SUCCESS)
		IOObjectRelease(found);
	return 0;
}
