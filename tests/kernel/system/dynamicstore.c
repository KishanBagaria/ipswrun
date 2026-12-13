// Read the dynamic store through the release's SystemConfiguration client.
#include <SystemConfiguration/SystemConfiguration.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
	SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("ipswrun.dynamicstore"), NULL, NULL);
	if (!store) return 1;
	// When the session starts configd, its plugins publish asynchronously.
	for (int i = 0; i < 100; i++) {
		CFArrayRef keys = SCDynamicStoreCopyKeyList(store, CFSTR("^State:/Network/.*"));
		if (!keys) return 2;
		CFIndex count = CFArrayGetCount(keys);
		CFRelease(keys);
		if (count) {
			CFRelease(store);
			puts("network state present");
			return 0;
		}
		usleep(50000);
	}
	CFRelease(store);
	return 3;
}
