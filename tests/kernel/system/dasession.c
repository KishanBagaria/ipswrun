// A Disk Arbitration session needs the daemon, even on a machine with no disks.
#include <DiskArbitration/DiskArbitration.h>
#include <stdio.h>

int main(void) {
	DASessionRef session = DASessionCreate(NULL);
	if (!session || CFGetTypeID(session) != DASessionGetTypeID()) return 1;
	CFRunLoopRef loop = CFRunLoopGetCurrent();
	CFStringRef mode = CFSTR("ipswrun.dasession");
	DASessionScheduleWithRunLoop(session, loop, mode);
	// A private mode has no other sources. It finishes immediately only
	// once the session removes its source.
	SInt32 scheduled = CFRunLoopRunInMode(mode, 0, false);
	DASessionUnscheduleFromRunLoop(session, loop, mode);
	SInt32 removed = CFRunLoopRunInMode(mode, 0, false);
	CFRelease(session);
	printf("session scheduled %d unscheduled %d\n", scheduled, removed);
	return scheduled != kCFRunLoopRunTimedOut || removed != kCFRunLoopRunFinished;
}
