// Isolated macOS guest only. Subscribe before publishing the resource
// scsid supplies. No subsequent lookup should be needed to start the driver.
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char driver[] = "AppleSCSISubsystemGlobals";

struct watch {
	const char *kind;
	io_iterator_t iterator;
	io_service_t service;
	int calls, matches, wrong;
};

static void arrived(void *ref, io_iterator_t iterator) {
	struct watch *w = ref;
	w->calls++;
	if (iterator != w->iterator) w->wrong++;
	io_service_t service;
	while ((service = IOIteratorNext(iterator))) {
		w->matches++;
		if (!w->service) w->service = service;
		else IOObjectRelease(service);
	}
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--isolated-guest") || geteuid() != 0) return 2;
	io_service_t resources = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("IOResources"));
	IONotificationPortRef port = IONotificationPortCreate(MACH_PORT_NULL);
	if (!resources || !port) return 3;
	struct watch watches[] = {
		{.kind = kIOPublishNotification}, {.kind = kIOFirstPublishNotification},
		{.kind = kIOMatchedNotification}, {.kind = kIOFirstMatchNotification},
	};
	enum { count = sizeof watches / sizeof watches[0] };
	for (int i = 0; i < count; i++) {
		struct watch *w = &watches[i];
		kern_return_t kr = IOServiceAddMatchingNotification(port, w->kind, IOServiceMatching(driver),
		    arrived, w, &w->iterator);
		if (kr || !w->iterator || IOIteratorNext(w->iterator)) {
			printf("%s initial registration %#x or driver already present\n", w->kind, kr);
			return 4;
		}
	}
	if (IORegistryEntrySetCFProperty(resources, CFSTR("com.apple.iokit.SCSISubsystemGlobals"), kCFBooleanTrue)) return 5;
	for (int i = 0; i < count; i++) {
		struct { mach_msg_header_t header; char rest[4096]; } message;
		kern_return_t kr = mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof message,
		    IONotificationPortGetMachPort(port), 1000, MACH_PORT_NULL);
		if (kr) {
			printf("after %d messages receive %#x\n", i, kr);
			for (int j = 0; j < count; j++) if (!watches[j].calls) printf("missing %s\n", watches[j].kind);
			return 6;
		}
		IODispatchCalloutFromMessage(NULL, &message.header, port);
	}
	io_service_t found = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching(driver));
	if (!found) return 7;
	int result = 0;
	for (int i = 0; i < count; i++) {
		struct watch *w = &watches[i];
		if (w->service != found) w->wrong++;
		printf("%s callbacks %d matches %d wrong %d\n", w->kind, w->calls, w->matches, w->wrong);
		if (w->calls != 1 || w->matches != 1 || w->wrong) result = 8;
		if (w->service) IOObjectRelease(w->service);
		IOObjectRelease(w->iterator);
	}
	// A new subscription must yield the existing service just once,
	// even though a class lookup also finds it.
	for (int i = 0; i < count; i++) {
		struct watch w = {.kind = watches[i].kind};
		if (IOServiceAddMatchingNotification(port, w.kind, IOServiceMatching(driver),
		    arrived, &w, &w.iterator)) return 9;
		io_service_t initial = IOIteratorNext(w.iterator);
		if (initial != found || IOIteratorNext(w.iterator)) {
			printf("%s wrong initial set\n", w.kind);
			return 10;
		}
		IOObjectRelease(initial);
		IOObjectRelease(w.iterator);
	}
	IOObjectRelease(found);
	IONotificationPortDestroy(port);
	IOObjectRelease(resources);
	return result;
}
