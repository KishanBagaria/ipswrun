// IOService::matchInternal accepts alternatives for each property test.
// Use boot resources and absent keys, without publishing anything.
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <stdio.h>

CFMutableDictionaryRef IOServiceMatching(const char *);
mach_port_t IOServiceGetMatchingService(mach_port_t, CFDictionaryRef);
kern_return_t IOObjectRelease(mach_port_t);

static int matches(int all, CFTypeRef exists, CFTypeRef properties) {
	CFMutableDictionaryRef d = IOServiceMatching("IOResources");
	if (all) CFDictionarySetValue(d, CFSTR("IOMatchAll"), kCFBooleanTrue);
	if (exists) CFDictionarySetValue(d, CFSTR("IOPropertyExistsMatch"), exists);
	if (properties) CFDictionarySetValue(d, CFSTR("IOPropertyMatch"), properties);
	mach_port_t service = IOServiceGetMatchingService(MACH_PORT_NULL, d);
	if (service) IOObjectRelease(service);
	return !!service;
}

static CFArrayRef alternatives(CFTypeRef first, CFTypeRef second) {
	const void *values[] = { first, second };
	return CFArrayCreate(NULL, values, 2, &kCFTypeArrayCallBacks);
}

static CFDictionaryRef properties(CFStringRef kit, CFStringRef bsd) {
	const void *keys[] = { CFSTR("IOKit"), CFSTR("IOBSD") };
	const void *values[] = { kit, bsd };
	return CFDictionaryCreate(NULL, keys, values, bsd ? 2 : 1,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}

mach_port_t IOIteratorNext(mach_port_t);
kern_return_t IOServiceGetMatchingServices(mach_port_t, CFDictionaryRef, mach_port_t *);
boolean_t IOObjectConformsTo(mach_port_t, const char *);

static int classless(CFStringRef key, CFStringRef value) {
	CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(d, CFSTR("IOPropertyExistsMatch"), CFSTR("IOKit"));
	if (key) CFDictionarySetValue(d, key, value);
	mach_port_t it = MACH_PORT_NULL, service;
	kern_return_t result = IOServiceGetMatchingServices(MACH_PORT_NULL, d, &it);
	int n = 0;
	while (it && (service = IOIteratorNext(it))) {
		n += IOObjectConformsTo(service, "IOResources");
		IOObjectRelease(service);
	}
	if (it) IOObjectRelease(it);
	return result == KERN_SUCCESS ? n : -1;
}

int main(void) {
	CFStringRef other = CFSTR("ipswrun.absent");
	printf("classless %d IOClass %d registry name %d provider %d name %d path %d wrong path %d\n",
	    classless(NULL, NULL), classless(CFSTR("IOClass"), other),
	    classless(CFSTR("IORegistryName"), other), classless(CFSTR("IOProviderClass"), other),
	    classless(CFSTR("IONameMatch"), other), classless(CFSTR("IOPathMatch"), CFSTR("IOService:/IOResources")),
	    classless(CFSTR("IOPathMatch"), other));
	CFStringRef absent = CFSTR("ipswrun.absent"), present = CFSTR("IOKit");
	CFArrayRef mixed = alternatives(absent, present);
	CFArrayRef missing = alternatives(absent, CFSTR("ipswrun.otherAbsent"));
	CFDictionaryRef exact = properties(CFSTR("IOService"), NULL);
	CFDictionaryRef wrong = properties(CFSTR("wrong"), NULL);
	CFDictionaryRef both = properties(CFSTR("IOService"), CFSTR("IOService"));
	CFDictionaryRef partial = properties(CFSTR("IOService"), CFSTR("wrong"));
	CFArrayRef either = alternatives(wrong, exact);
	CFArrayRef neither = alternatives(wrong, partial);
	for (int all = 0; all <= 1; all++) {
		printf("all %d absent %d present %d\n", all,
		    matches(all, absent, NULL), matches(all, present, NULL));
		printf("exists mixed %d missing %d\n",
		    matches(all, mixed, NULL), matches(all, missing, NULL));
		printf("properties exact %d wrong %d both %d partial %d\n",
		    matches(all, NULL, exact), matches(all, NULL, wrong),
		    matches(all, NULL, both), matches(all, NULL, partial));
		printf("alternatives either %d neither %d\n",
		    matches(all, NULL, either), matches(all, NULL, neither));
		printf("combined both %d missing %d wrong %d\n",
		    matches(all, mixed, either), matches(all, missing, either),
		    matches(all, mixed, neither));
	}
	CFRelease(neither);
	CFRelease(either);
	CFRelease(partial);
	CFRelease(both);
	CFRelease(wrong);
	CFRelease(exact);
	CFRelease(missing);
	CFRelease(mixed);
	return 0;
}
