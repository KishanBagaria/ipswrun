// Compare direct reads of the registry root with its property table.
// IORegistryGetRootEntry is distinct from the root device in IOService:/.
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <stdio.h>

mach_port_t IORegistryGetRootEntry(mach_port_t);
kern_return_t IORegistryEntryGetProperty(mach_port_t, const char *, void *, uint32_t *);
CFTypeRef IORegistryEntryCreateCFProperty(mach_port_t, CFStringRef, CFAllocatorRef, uint32_t);
kern_return_t IORegistryEntryCreateCFProperties(mach_port_t, CFMutableDictionaryRef *, CFAllocatorRef, uint32_t);
kern_return_t IOObjectRelease(mach_port_t);

int main(void) {
	mach_port_t root = IORegistryGetRootEntry(MACH_PORT_NULL);
	CFMutableDictionaryRef table = NULL;
	if (!root || IORegistryEntryCreateCFProperties(root, &table, NULL, 0) || !table)
		return 1;
	const char *names[] = {"OSKernelCPUType", "IODeviceMemory", "IOInterruptControllers", "IOInterruptSpecifiers"};
	for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
		CFStringRef key = CFStringCreateWithCString(NULL, names[i], kCFStringEncodingASCII);
		CFTypeRef value = IORegistryEntryCreateCFProperty(root, key, NULL, 0);
		char buf[4096];
		uint32_t size = sizeof buf;
		kern_return_t kr = IORegistryEntryGetProperty(root, names[i], buf, &size);
		printf("%s table %d direct %d bytes %#x size %u\n", names[i],
		    CFDictionaryContainsKey(table, key), value != NULL, kr, size);
		if (value) CFRelease(value);
		CFRelease(key);
	}
	CFRelease(table);
	IOObjectRelease(root);
	return 0;
}
