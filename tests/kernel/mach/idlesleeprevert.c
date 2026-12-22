// Run as root. The power root's request that an idle sleep under way be given up
// (kPMRequestIdleSleepRevert), of an administrator and then of a user: none in and one scalar out,
// whether it could be, or kIOReturnBadArgument; of one who is not root, kIOReturnNotPrivileged.
#include <IOKit/IOKitLib.h>
#include <stdio.h>
#include <unistd.h>

static void ask(io_connect_t c) {
	uint64_t in = 1, out[2] = {7, 7};
	uint32_t n = 1;
	kern_return_t r = IOConnectCallScalarMethod(c, 17, NULL, 0, out, &n);
	printf("revert: %#x, %u out: %llu\n", r, n, out[0]);
	printf("none out: %#x\n", IOConnectCallScalarMethod(c, 17, NULL, 0, NULL, NULL));
	n = 2;
	r = IOConnectCallScalarMethod(c, 17, NULL, 0, out, &n);
	printf("room for two: %#x, %u out\n", r, n);
	n = 1;
	printf("one in: %#x\n", IOConnectCallScalarMethod(c, 17, &in, 1, out, &n));
}

int main(void) {
	io_service_t root = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("IOPMrootDomain"));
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
