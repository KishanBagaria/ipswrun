// A framework's XPC service of the type Application (UIFoundation's nsattributedstringagent):
// launchd finds it for a connection of a process that has loaded the framework, in that
// process's own domain, and not before; bootstrap_look_up finds it neither before nor after.
#include "appservice.h"

int main(void) {
	return probe("com.apple.textkit.nsattributedstringagent", "UIFoundation",
	             "/System/Library/PrivateFrameworks/UIFoundation.framework/UIFoundation");
}
