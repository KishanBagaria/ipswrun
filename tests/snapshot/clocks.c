// clocks.c: has IOKit find the machine's clocks of the day (IORTC), which starts their drivers, and
// each driver's start reads its clock's registers. Prints each clock's name and how many there are.
#include <IOKit/IOKitLib.h>
#include <stdio.h>

int main(void) {
	io_iterator_t it;
	kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IORTC"), &it);
	if (kr != KERN_SUCCESS) {
		printf("IOServiceGetMatchingServices: %#x\n", kr);
		return 1;
	}
	int n = 0;
	for (io_service_t s; (s = IOIteratorNext(it)); n++) {
		io_name_t name;
		IORegistryEntryGetName(s, name);
		printf("%s\n", name);
		IOObjectRelease(s);
	}
	printf("%d clocks\n", n);
	return n == 0;
}
