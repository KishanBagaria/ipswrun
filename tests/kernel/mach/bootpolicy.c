// Open the release's BootPolicy service without any entitlements.
// No user client methods are called.
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <stdio.h>

// IOKit.framework declarations absent from the iOS SDK headers.
typedef mach_port_t io_service_t, io_connect_t;
CFMutableDictionaryRef IOServiceMatching(const char *name);
io_service_t IOServiceGetMatchingService(mach_port_t main, CFDictionaryRef matching);
kern_return_t IOServiceOpen(io_service_t service, task_t task, uint32_t type, io_connect_t *out);
kern_return_t IOServiceClose(io_connect_t connection);
kern_return_t IOObjectRelease(mach_port_t object);

int main(void) {
	io_service_t service = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("BootPolicy"));
	if (!service) {
		// The iPhone15,2 restore has no BootPolicy driver in its kernelcache.
		puts("no BootPolicy service");
		return 0;
	}
	io_connect_t connection = MACH_PORT_NULL;
	kern_return_t result = IOServiceOpen(service, mach_task_self(), 0, &connection);
	printf("open %#x connection %d\n", result, connection != MACH_PORT_NULL);
	if (connection) IOServiceClose(connection);
	IOObjectRelease(service);
	return 0;
}
