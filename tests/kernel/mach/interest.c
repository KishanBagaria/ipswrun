// Asks to be told of a service of the I/O Registry (IOServiceAddInterestNotification): which
// entries take it, which kinds of interest there are, and what stands for the asking. Nothing is
// told for having asked.
//
//   ipswrun latest tests/kernel/mach/interest.c
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <stdio.h>

// IOKit.framework's, which the iOS SDK has no headers for.
typedef mach_port_t io_object_t;
typedef char io_name_t[128];
typedef struct IONotificationPort *IONotificationPortRef;
typedef void (*IOServiceInterestCallback)(void *refcon, io_object_t service, uint32_t type, void *argument);
io_object_t IORegistryGetRootEntry(mach_port_t main);
io_object_t IORegistryEntryFromPath(mach_port_t main, const char *path);
IONotificationPortRef IONotificationPortCreate(mach_port_t main);
mach_port_t IONotificationPortGetMachPort(IONotificationPortRef port);
void IONotificationPortDestroy(IONotificationPortRef port);
kern_return_t IOServiceAddInterestNotification(IONotificationPortRef port, io_object_t service, const io_name_t kind, IOServiceInterestCallback callback, void *refcon, io_object_t *notification);
kern_return_t IOObjectGetClass(io_object_t object, io_name_t name);
kern_return_t IORegistryEntryGetName(io_object_t entry, io_name_t name);
kern_return_t IOServiceGetBusyState(io_object_t service, uint32_t *busy);
CFTypeRef IORegistryEntryCreateCFProperty(io_object_t entry, CFStringRef key, CFAllocatorRef allocator, uint32_t options);
kern_return_t IOObjectRelease(io_object_t object);

static void told(void *refcon, io_object_t service, uint32_t type, void *argument) {}

int main(void) {
	const char *paths[] = {"IOService:/", "IODeviceTree:/", "IODeviceTree:/chosen", NULL};
	const char *kinds[] = {"IOGeneralInterest", "IOBusyInterest", "IOAppPowerStateInterest", "IOPriorityPowerStateInterest", "IOConsoleSecurityInterest", "IOPMSystemCapabilityInterest", "IONoSuchInterest", "", NULL};
	for (int i = -1; i < 0 || paths[i]; i++) {
		io_object_t entry = i < 0 ? IORegistryGetRootEntry(MACH_PORT_NULL) : IORegistryEntryFromPath(MACH_PORT_NULL, paths[i]);
		printf("%s: %s\n", i < 0 ? "the registry's root" : paths[i], entry ? "found" : "not found");
		if (!entry) {
			continue;
		}
		for (int k = 0; kinds[k]; k++) {
			IONotificationPortRef port = IONotificationPortCreate(MACH_PORT_NULL);
			io_object_t asked = 0;
			kern_return_t kr = IOServiceAddInterestNotification(port, entry, kinds[k], told, NULL, &asked);
			printf("  interest \"%s\": %#x, an object %s", kinds[k], kr, asked ? "given" : "not given");
			if (kr == 0) {
				struct {
					mach_msg_header_t header;
					char rest[4096];
				} message;
				kern_return_t got = mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof message, IONotificationPortGetMachPort(port), 100, MACH_PORT_NULL);
				if (got == 0) {
					printf(", told at once: id %d of %u bytes", message.header.msgh_id, message.header.msgh_size);
				} else {
					printf(", told nothing at once (%#x)", got);
				}
				io_name_t class;
				kr = IOObjectGetClass(asked, class);
				printf(", of class %s", kr ? "unknown" : class);
				io_name_t name;
				uint32_t busy = 0;
				printf(", its name %#x, its being busy %#x, a property of it %s", IORegistryEntryGetName(asked, name), IOServiceGetBusyState(asked, &busy), IORegistryEntryCreateCFProperty(asked, CFSTR("IOClass"), NULL, 0) ? "given" : "not given");
				printf(", released %#x", IOObjectRelease(asked));
			}
			printf("\n");
			IONotificationPortDestroy(port);
		}
		IOObjectRelease(entry);
	}
	return 0;
}
