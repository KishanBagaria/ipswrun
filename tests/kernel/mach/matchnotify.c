// Guest only. XNU's IOResources::setProperties publishes each resource,
// registering the same service again. Drain its iterator in the callback
// so a second registration can notify the listener again.
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

// IOKit.framework, also on iOS where the SDK lacks these headers.
typedef struct IONotificationPort *IONotificationPortRef;
typedef void (*IOServiceMatchingCallback)(void *, mach_port_t);
CFMutableDictionaryRef IOServiceMatching(const char *);
mach_port_t IOServiceGetMatchingService(mach_port_t, CFDictionaryRef);
kern_return_t IORegistryEntrySetCFProperty(mach_port_t, CFStringRef, CFTypeRef);
IONotificationPortRef IONotificationPortCreate(mach_port_t);
mach_port_t IONotificationPortGetMachPort(IONotificationPortRef);
void IONotificationPortDestroy(IONotificationPortRef);
kern_return_t IOServiceAddMatchingNotification(IONotificationPortRef, const char *,
    CFDictionaryRef, IOServiceMatchingCallback, void *, mach_port_t *);
void IODispatchCalloutFromMessage(void *, mach_msg_header_t *, void *);
mach_port_t IOIteratorNext(mach_port_t);
kern_return_t IOObjectRelease(mach_port_t);

struct watch {
	mach_port_t iterator, resources;
	int calls, matches, wrong;
};

static void matched(void *ref, mach_port_t iterator) {
	struct watch *w = ref;
	w->calls++;
	if (iterator != w->iterator) w->wrong++;
	mach_port_t service;
	while ((service = IOIteratorNext(iterator))) {
		if (service == w->resources) w->matches++;
		else w->wrong++;
		IOObjectRelease(service);
	}
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--isolated-guest") || geteuid() != 0) return 2;
	CFStringRef key = CFSTR("org.ipswrun.test.matchnotify");
	struct watch w = {0};
	w.resources = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("IOResources"));
	IONotificationPortRef port = IONotificationPortCreate(MACH_PORT_NULL);
	if (!w.resources || !port) return 3;
	CFMutableDictionaryRef d = IOServiceMatching("IOResources");
	CFDictionarySetValue(d, CFSTR("IOPropertyExistsMatch"), key);
	kern_return_t kr = IOServiceAddMatchingNotification(port, "IOServiceMatched", d, matched, &w, &w.iterator);
	if (kr || !w.iterator || IOIteratorNext(w.iterator)) return 4;
	for (int i = 1; i <= 2; i++) {
		kr = IORegistryEntrySetCFProperty(w.resources, key, i == 1 ? kCFBooleanTrue : kCFBooleanFalse);
		if (kr) return 5;
		struct { mach_msg_header_t header; char rest[4096]; } message;
		kr = mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof message,
		    IONotificationPortGetMachPort(port), 1000, MACH_PORT_NULL);
		if (kr) {
			printf("publication %d receive %#x\n", i, kr);
			return 6;
		}
		IODispatchCalloutFromMessage(NULL, &message.header, port);
		printf("publication %d callbacks %d matches %d wrong %d\n", i, w.calls, w.matches, w.wrong);
		if (w.calls != i || w.matches != i || w.wrong) return 7;
	}
	IOObjectRelease(w.iterator);
	IONotificationPortDestroy(port);
	IOObjectRelease(w.resources);
	return 0;
}
