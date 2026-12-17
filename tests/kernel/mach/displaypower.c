// Run as root. The power root's request that the display be on (kPMSetDisplayPowerOn), of an
// administrator and then of a user: one scalar in and none out, or kIOReturnBadArgument; of one
// who is not root, kIOReturnNotPrivileged.
#include <IOKit/IOKitLib.h>
#include <stdio.h>
#include <unistd.h>

static void ask(io_connect_t c) {
	uint64_t in = 1, out[1];
	uint32_t n = 1;
	printf("on: %#x\n", IOConnectCallScalarMethod(c, 15, &in, 1, NULL, NULL));
	printf("on, one out: %#x\n", IOConnectCallScalarMethod(c, 15, &in, 1, out, &n));
	printf("none in: %#x\n", IOConnectCallScalarMethod(c, 15, NULL, 0, NULL, NULL));
}

int main(void) {
	io_service_t root = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPMrootDomain"));
	io_connect_t c = 0;
	printf("open: %#x\n", IOServiceOpen(root, mach_task_self(), 0, &c));
	ask(c);
	IOServiceClose(c);
	if (setuid(501) != 0) {
		perror("setuid");
		return 1;
	}
	printf("open as a user: %#x\n", IOServiceOpen(root, mach_task_self(), 0, &c));
	ask(c);
	return 0;
}
