// Unentitled root-domain writes. Supply no valid setting values.
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <stdio.h>
#include <unistd.h>

// IOKit.framework declarations absent from the iOS SDK headers.
mach_port_t IORegistryEntryFromPath(mach_port_t, const char *);
kern_return_t IORegistryEntrySetCFProperties(mach_port_t, CFTypeRef);
kern_return_t IORegistryEntrySetCFProperty(mach_port_t, CFStringRef, CFTypeRef);
CFTypeRef IORegistryEntryCreateCFProperty(mach_port_t, CFStringRef, CFAllocatorRef, uint32_t);
kern_return_t IOObjectRelease(mach_port_t);

int main(void) {
	if (!geteuid()) return 2;
	mach_port_t root = IORegistryEntryFromPath(MACH_PORT_NULL, "IOPower:/IOPowerConnection/IOPMrootDomain");
	if (!root) return 1;
	// The trace handler publishes a status code only when registered.
	const CFStringRef privateKeys[] = {CFSTR("PMStatusCode"), CFSTR("TimeZoneOffsetSeconds"),
	    CFSTR("Sleep On Power Button"), CFSTR("PowerByCalendarDate"), CFSTR("WakeByCalendarDate")};
	for (unsigned i = 0; i < sizeof privateKeys / sizeof privateKeys[0]; i++) {
		char name[64];
		if (!CFStringGetCString(privateKeys[i], name, sizeof name, kCFStringEncodingUTF8)) return 4;
		CFTypeRef value = IORegistryEntryCreateCFProperty(root, privateKeys[i], NULL, 0);
		printf("published %s %d\n", name, value != NULL);
		if (value) CFRelease(value);
	}
	CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	printf("scalar %#x\n", IORegistryEntrySetCFProperties(root, CFSTR("invalid")));
	printf("empty %#x\n", IORegistryEntrySetCFProperties(root, d));
	const CFStringRef keys[] = {CFSTR("SleepDisabled"), CFSTR("Standby Enabled"),
	    CFSTR("DestroyFVKeyOnStandby"), CFSTR("SleepWakeUUID"), CFSTR("Sleep On Power Button"),
	    CFSTR("TimeZoneOffsetSeconds"), CFSTR("PowerByCalendarDate"), CFSTR("WakeByCalendarDate"),
	    CFSTR("wake"), CFSTR("poweron"), CFSTR("WakeRelativeToSleep"), CFSTR("PowerRelativeToShutdown")};
	for (unsigned i = 0; i < sizeof keys / sizeof keys[0]; i++) {
		char name[64];
		if (!CFStringGetCString(keys[i], name, sizeof name, kCFStringEncodingUTF8)) return 3;
		printf("%s %#x\n", name, IORegistryEntrySetCFProperty(root, keys[i], d));
	}
	CFDictionarySetValue(d, CFSTR("wake"), CFSTR("invalid"));
	CFDictionarySetValue(d, CFSTR("poweron"), CFSTR("invalid"));
	printf("pair %#x\n", IORegistryEntrySetCFProperties(root, d));
	CFRelease(d);
	IOObjectRelease(root);
	return 0;
}
