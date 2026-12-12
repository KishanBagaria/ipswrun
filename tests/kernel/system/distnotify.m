// The distributed center sends the object and dictionary through distnoted.
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <unistd.h>

static void receive(CFNotificationCenterRef center, void *observer, CFStringRef name,
                    const void *object, CFDictionaryRef info) {
	if (object && CFEqual(object, CFSTR("sender")) && info &&
	    [((__bridge NSDictionary *)info)[@"value"] isEqual:@"ok"])
		*(int *)observer = 1;
}

int main(void) {
	@autoreleasepool {
		// The iOS SDK omits the declaration.
		CFNotificationCenterRef (*getCenter)(void) = dlsym(RTLD_DEFAULT, "CFNotificationCenterGetDistributedCenter");
		if (!getCenter) return 1;
		CFNotificationCenterRef center = getCenter();
		if (!center) return 1;
		int received = 0;
		CFStringRef name = CFStringCreateWithFormat(NULL, NULL, CFSTR("run.ipsw.distnotify.%d"), getpid());
		CFNotificationCenterAddObserver(center, &received, receive, name, CFSTR("sender"), CFNotificationSuspensionBehaviorDeliverImmediately);
		CFNotificationCenterPostNotification(center, name, CFSTR("sender"), (__bridge CFDictionaryRef)@{@"value": @"ok"}, true);
		for (int i = 0; i < 30 && !received; i++)
			CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.1, true);
		CFNotificationCenterRemoveObserver(center, &received, name, CFSTR("sender"));
		CFRelease(name);
		printf("distributed payload received: %d\n", received);
		return !received;
	}
}
