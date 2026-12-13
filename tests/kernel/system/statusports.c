// SystemStatus advertises distinct services. Looking up a name twice
// returns the same send right without sending any application messages.
#include <mach/mach.h>
#include <stdio.h>

extern mach_port_t bootstrap_port;
kern_return_t bootstrap_look_up(mach_port_t, const char *, mach_port_t *);

int main(void) {
	const char *names[] = {"com.apple.systemstatus", "com.apple.systemstatus.publisher",
	                       "com.apple.systemstatus.activityattribution"};
	mach_port_t ports[3] = {0};
	for (int i = 0; i < 3; i++) {
		mach_port_t again = MACH_PORT_NULL;
		kern_return_t first = bootstrap_look_up(bootstrap_port, names[i], &ports[i]);
		kern_return_t second = bootstrap_look_up(bootstrap_port, names[i], &again);
		printf("%s %d %d stable %d\n", names[i], first, second,
		       MACH_PORT_VALID(again) && again == ports[i]);
	}
	printf("distinct %d\n", ports[0] != ports[1] && ports[1] != ports[2] && ports[0] != ports[2]);
	return 0;
}
