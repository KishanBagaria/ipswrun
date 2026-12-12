// A non-launching publisher and an ordinary consumer of the same job.
// Reserving the consumer must not expose the publisher.
#include <mach/mach.h>
#include <stdio.h>

extern kern_return_t bootstrap_look_up(mach_port_t, const char *, mach_port_t *);

int main(void) {
	const char *publisher = "com.apple.deviceconfigurationd.publisher";
	const char *consumer = "com.apple.deviceconfigurationd.consumer";
	const char *names[] = {publisher, consumer, publisher};
	for (int i = 0; i < 3; i++) {
		mach_port_t port = MACH_PORT_NULL;
		kern_return_t kr = bootstrap_look_up(bootstrap_port, names[i], &port);
		printf("%s: %d\n", names[i], kr);
		if (kr != (i == 1 ? 0 : 1102)) return 1;
		if (port) mach_port_deallocate(mach_task_self(), port);
	}
	return 0;
}
