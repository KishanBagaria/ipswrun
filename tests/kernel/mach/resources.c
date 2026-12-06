// IOResources, the kernel's service for what the system has with no hardware behind it: that a
// search finds it, what it says it is, and that only root may publish a resource by setting a
// property of it. As root it publishes the resource scsid does at a Mac's start, finds the driver
// that waited for it (AppleSCSISubsystemGlobals, of the SCSI family in the kernel) and gives it
// what scsid gives it, an empty table of masked units. It prints the same natively on a Mac as
// under ipswrun; as root only where the Mac may be changed so (a virtual machine).
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	io_service_t resources = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("IOResources"));
	printf("IOResources: found %d\n", resources != 0);
	io_name_t class = "";
	kern_return_t classed = IOObjectGetClass(resources, class);
	printf("its class: %#x \"%s\"; a service %d, a connection %d\n", classed, class, IOObjectConformsTo(resources, "IOService"),
		IOObjectConformsTo(resources, "IOUserClient"));
	CFTypeRef override = IORegistryEntryCreateCFProperty(resources, CFSTR("IOClassNameOverride"), NULL, 0);
	printf("another name for its class: %d\n", override != NULL);
	printf("as root: %d\n", geteuid() == 0);
	printf("a string for its properties: %#x\n", IORegistryEntrySetCFProperties(resources, CFSTR("not a dictionary")));
	printf("the SCSI subsystem's resource published: %#x\n",
		IORegistryEntrySetCFProperty(resources, CFSTR("com.apple.iokit.SCSISubsystemGlobals"), kCFBooleanTrue));
	if (geteuid() != 0) return 0;
	io_service_t globals = 0;
	for (int i = 0; i < 50 && !globals; i++) {
		globals = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("AppleSCSISubsystemGlobals"));
		if (!globals) usleep(100000);
	}
	printf("the driver that waited for it: found %d\n", globals != 0);
	class[0] = 0;
	classed = IOObjectGetClass(globals, class);
	printf("its class: %#x \"%s\"; a service %d\n", classed, class, IOObjectConformsTo(globals, "IOService"));
	CFArrayRef none = CFArrayCreate(NULL, NULL, 0, &kCFTypeArrayCallBacks);
	printf("an empty table of masked units: %#x\n", IORegistryEntrySetCFProperty(globals, CFSTR("LUN Mask Table"), none));
	printf("a string for its properties: %#x\n", IORegistryEntrySetCFProperties(globals, CFSTR("not a dictionary")));
	return 0;
}
