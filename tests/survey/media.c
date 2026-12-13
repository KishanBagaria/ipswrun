// Build with clang -framework IOKit -framework CoreFoundation -o media tests/survey/media.c
// Run natively or with ipswrun --device VirtualMac2,1 --identity --restore-disk 26B131 ./media
// macOS 27.2.1, native and guest: class=1 unrelated=0 walk=1 flat=1 inherited=1 links=1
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

static int has(io_service_t entry, const char *plane, CFStringRef key, IOOptionBits options) {
	CFTypeRef value = IORegistryEntrySearchCFProperty(entry, plane, key, NULL, options);
	if (value) CFRelease(value);
	return !!value;
}

// APFS volumes inherit their media icon from the storage device. A bad
// plane still permits the volume's own BSD name, but cannot reach the icon.
static int inheritedIcon(io_iterator_t media) {
	const IOOptionBits up = kIORegistryIterateParents | kIORegistryIterateRecursively;
	IOIteratorReset(media);
	io_service_t entry;
	while ((entry = IOIteratorNext(media))) {
		if (IOObjectConformsTo(entry, "AppleAPFSVolume")) {
			CFStringRef icon = CFSTR("IOMediaIcon");
			int ok = !has(entry, kIOServicePlane, icon, 0) &&
			         !has(entry, kIOServicePlane, icon, kIORegistryIterateParents) &&
			         !has(entry, kIOServicePlane, icon, kIORegistryIterateRecursively) &&
			          has(entry, kIOServicePlane, icon, up) &&
			         !has(entry, "NoSuchPlane", icon, up) &&
			          has(entry, "NoSuchPlane", CFSTR("BSD Name"), up);
			IOObjectRelease(entry);
			return ok;
		}
		IOObjectRelease(entry);
	}
	return 0;
}

static int directLinks(io_service_t disk, io_object_t first) {
	io_iterator_t children = 0, parents = 0, invalid = 0;
	if (!IORegistryEntryInPlane(disk, "NoSuchPlane") || !IORegistryEntryInPlane(disk, "")) return 0;
	if (IORegistryEntryCreateIterator(disk, "NoSuchPlane", 0, &invalid) != kIOReturnBadArgument) return 0;
	io_iterator_t power = 0;
	if (IORegistryEntryCreateIterator(disk, kIOPowerPlane, 0, &power) || !power) return 0;
	IOObjectRelease(power);
	if (IORegistryEntryGetChildIterator(disk, "NoSuchPlane", &invalid) || invalid) return 0;
	if (IORegistryEntryGetParentIterator(disk, "NoSuchPlane", &invalid) || invalid) return 0;
	if (IORegistryEntryGetChildIterator(disk, kIOServicePlane, &children) || !children) return 0;
	int count = 0, ok = 1;
	io_object_t child;
	while ((child = IOIteratorNext(children))) {
		if (!count && child != first) ok = 0;
		count++;
		int found = 0;
		if (!IORegistryEntryGetParentIterator(child, kIOServicePlane, &parents) && parents) {
			io_object_t parent;
			while ((parent = IOIteratorNext(parents))) {
				if (parent == disk) found = 1;
				IOObjectRelease(parent);
			}
			IOObjectRelease(parents);
		}
		IOObjectRelease(child);
		if (!found) ok = 0;
	}
	IOObjectRelease(children);
	return ok && count;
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
	int inherited = inheritedIcon(media);
	int links = directLinks(disk, child);
	printf("class=%d unrelated=%d walk=%d flat=%d inherited=%d links=%d\n", own, unrelated, levels, flat, inherited, links);
	if (again) IOObjectRelease(again);
	if (child) IOObjectRelease(child);
	IOObjectRelease(walk);
	IOObjectRelease(disk);
	IOObjectRelease(media);
	return !(own == 1 && unrelated == 0 && levels && flat && inherited && links);
}
