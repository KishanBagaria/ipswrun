// Build with clang -framework DiskArbitration -framework IOKit -framework CoreFoundation -o mountmedia tests/survey/mountmedia.c
// Run natively or with --device VirtualMac2,1 --restore-disk --identity --root
// macOS 27.2.1 native and VirtualMac with --identity: media=1 uuidMatch=1 description=1 for each,
// role=Data and role=Preboot for theirs; / is role=System on VirtualMac, whose restore disk has no
// snapshot, and of no role natively, where it is the sealed snapshot (macOS 27.3)
#include <CoreFoundation/CoreFoundation.h>
#include <DiskArbitration/DiskArbitration.h>
#include <IOKit/IOKitLib.h>
#include <stdio.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <unistd.h>
#include <uuid/uuid.h>

static int check(DASessionRef session, const char *path) {
	struct statfs fs;
	struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT,
	    .volattr = ATTR_VOL_INFO | ATTR_VOL_MOUNTEDDEVICE | ATTR_VOL_UUID};
	struct {
		uint32_t length;
		attrreference_t device;
		uuid_t uuid;
		char strings[1024];
	} attrs;
	if (statfs(path, &fs) || getattrlist(path, &list, &attrs, sizeof attrs, 0)) {
		perror(path);
		return 1;
	}
	const char *device = (const char *)&attrs.device + attrs.device.attr_dataoffset;
	if (strcmp(device, fs.f_mntfromname)) return 1;
	CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, strlen(path), true);
	DADiskRef disk = DADiskCreateFromVolumePath(NULL, session, url);
	CFRelease(url);
	io_service_t media = disk ? DADiskCopyIOMedia(disk) : 0;
	CFDictionaryRef description = disk ? DADiskCopyDescription(disk) : NULL;
	int matched = 0;
	char role[64] = "";
	if (media) {
		CFTypeRef roles = IORegistryEntryCreateCFProperty(media, CFSTR("Role"), NULL, 0);
		if (roles && CFGetTypeID(roles) == CFArrayGetTypeID() && CFArrayGetCount(roles) > 0) {
			CFStringRef first = CFArrayGetValueAtIndex(roles, 0);
			if (CFGetTypeID(first) == CFStringGetTypeID())
				CFStringGetCString(first, role, sizeof role, kCFStringEncodingUTF8);
		}
		if (roles) CFRelease(roles);
		CFStringRef prop = IORegistryEntryCreateCFProperty(media, CFSTR("UUID"), NULL, 0);
		if (prop && CFGetTypeID(prop) == CFStringGetTypeID()) {
			CFUUIDRef id = CFUUIDCreateFromString(NULL, prop);
			if (id) {
				CFUUIDBytes bytes = CFUUIDGetUUIDBytes(id);
				matched = !memcmp(&bytes, attrs.uuid, sizeof attrs.uuid);
				CFRelease(id);
			}
		}
		if (prop) CFRelease(prop);
		IOObjectRelease(media);
	}
	printf("%s from=%s media=%d uuidMatch=%d description=%d role=%s\n", path, device, !!media, matched, !!description, role);
	int failed = *device ? (!matched || !description) : (media != 0 || !strcmp(path, "/"));
	if (description) CFRelease(description);
	if (disk) CFRelease(disk);
	return failed;
}

int main(void) {
	DASessionRef session = DASessionCreate(NULL);
	if (!session) return 1;
	int failed = check(session, "/");
	failed |= check(session, "/System/Volumes/Data");
	failed |= check(session, "/System/Volumes/Preboot");
	CFRelease(session);
	return failed;
}
