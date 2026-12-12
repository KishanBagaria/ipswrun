// Build with clang -framework IOKit -framework CoreFoundation -o media tests/survey/media.c
// Run natively or with ipswrun --device VirtualMac2,1 --identity --restore-disk 26B131 ./media
// macOS 27.2.1, native and guest: class=1 unrelated=0 walk=1 flat=1
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <stdio.h>

static int matches(io_service_t service, const char *name) {
	CFDictionaryRef table = IOServiceMatching(name);
	boolean_t result = 0;
	kern_return_t kr = IOServiceMatchPropertyTable(service, table, &result);
	CFRelease(table);
	return kr == KERN_SUCCESS ? (int)result : -1;
}

int main(void) {
	io_iterator_t media = 0, walk = 0;
	if (IOServiceGetMatchingServices(0, IOServiceMatching("IOMedia"), &media)) return 1;
	io_service_t disk = IOIteratorNext(media);
	if (!disk) return 1;
	int flat = IORegistryIteratorExitEntry(media) == kIOReturnBadArgument &&
	           IORegistryIteratorEnterEntry(media) == kIOReturnBadArgument;
	int own = matches(disk, "IOMedia");
	int unrelated = matches(disk, "IOUSBHostDevice");
	if (IORegistryEntryCreateIterator(disk, kIOServicePlane, 0, &walk)) return 1;
	io_object_t child = IOIteratorNext(walk);
	int levels = child && IORegistryIteratorExitEntry(walk) == kIOReturnNoDevice &&
	             !IORegistryIteratorEnterEntry(walk) && !IORegistryIteratorExitEntry(walk);
	IOIteratorReset(walk);
	io_object_t again = IOIteratorNext(walk);
	levels = levels && IOIteratorIsValid(walk) && again == child;
	printf("class=%d unrelated=%d walk=%d flat=%d\n", own, unrelated, levels, flat);
	if (again) IOObjectRelease(again);
	if (child) IOObjectRelease(child);
	IOObjectRelease(walk);
	IOObjectRelease(disk);
	IOObjectRelease(media);
	return !(own == 1 && unrelated == 0 && levels && flat);
}
