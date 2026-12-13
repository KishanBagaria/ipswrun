// Read-only IOResources notification probe. Resetting a notification
// iterator must not replay entries consumed by IOIteratorNext.
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <stdio.h>

typedef struct IONotificationPort *IONotificationPortRef;
IONotificationPortRef IONotificationPortCreate(mach_port_t);
void IONotificationPortDestroy(IONotificationPortRef);
CFMutableDictionaryRef IOServiceMatching(const char *);
kern_return_t IOServiceAddMatchingNotification(IONotificationPortRef, const char *,
    CFDictionaryRef, void (*)(void *, mach_port_t), void *, mach_port_t *);
mach_port_t IOIteratorNext(mach_port_t);
void IOIteratorReset(mach_port_t);
boolean_t IOIteratorIsValid(mach_port_t);
kern_return_t IOObjectGetClass(mach_port_t, char *);
uint32_t IOObjectGetRetainCount(mach_port_t);
boolean_t IOObjectConformsTo(mach_port_t, const char *);
kern_return_t IOObjectRelease(mach_port_t);

static void callback(void *ref, mach_port_t iterator) {}

int main(void) {
	IONotificationPortRef n = IONotificationPortCreate(0);
	if (!n) return 1;
	const char *kinds[] = {"IOServicePublish", "IOServiceFirstPublish", "IOServiceMatched",
	    "IOServiceFirstMatch", "IOServiceTerminate", "IOServiceWillTerminate"};
	const char *classes[] = {"IOServiceUserNotification", "IOUserNotification", "IOUserIterator",
	    "OSIterator", "OSObject"};
	for (int i = 0; i < 6; i++) {
		mach_port_t iter = 0;
		char name[128] = {0};
		int r = IOServiceAddMatchingNotification(n, kinds[i], IOServiceMatching("IOResources"), callback, NULL, &iter);
		if (r || IOObjectGetClass(iter, name)) return 2;
		printf("%s %x class %s refs %u valid %d ", kinds[i], r, name,
		       IOObjectGetRetainCount(iter), IOIteratorIsValid(iter));
		for (int j = 0; j < 5; j++) printf("%d", IOObjectConformsTo(iter, classes[j]));
		for (int j = 0; j < 3; j++) {
			mach_port_t o = IOIteratorNext(iter);
			printf(" %d", !!o);
			if (o) IOObjectRelease(o);
			IOIteratorReset(iter);
		}
		printf("\n");
		IOObjectRelease(iter);
	}
	IONotificationPortDestroy(n);
	return 0;
}
