// Both service bundles omit ServiceType. Their names should become
// available only to the process that loads the corresponding framework.
#include "appservice.h"
#include <TargetConditionals.h>

int main(void) {
#if TARGET_OS_OSX
	return probe("com.apple.foundation.UserScriptService", "Foundation",
	             "/System/Library/Frameworks/Foundation.framework/Foundation");
#else
	return probe("com.apple.icloud.FindMyDevice.FindMyDeviceUserNotificationsXPCService", "FindMyDevice",
	             "/System/Library/PrivateFrameworks/FindMyDevice.framework/FindMyDevice");
#endif
}
