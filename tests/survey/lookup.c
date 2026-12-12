// Guest only. A lookup reserves a port. Queue a first message to request
// activation, then stay alive so the survey can observe the provider.
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

// Of bootstrap.h, which the SDK of iOS has not.
extern mach_port_t bootstrap_port;
kern_return_t bootstrap_look_up(mach_port_t bootstrap, const char *name, mach_port_t *port);

int main(int argc, char **argv) {
	if (argc != 3 || strcmp(argv[1], "--guest-only")) return 2;
	const char *name = argv[2];
	mach_port_t port = MACH_PORT_NULL;
	kern_return_t r = bootstrap_look_up(bootstrap_port, name, &port);
	if (r != KERN_SUCCESS) {
		fprintf(stderr, "survey: lookup failed for %s (%d)\n", name, r);
		return 1;
	}

	// No service-specific request or reply. A successful send alone cannot
	// establish that launchd started the job or that it checked in.
	mach_msg_header_t h = {MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), sizeof h, port, MACH_PORT_NULL, 0, 0};
	r = mach_msg(&h, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof h, 0, MACH_PORT_NULL, 1000, MACH_PORT_NULL);
	if (r != MACH_MSG_SUCCESS) {
		fprintf(stderr, "survey: send failed for %s (%#x)\n", name, r);
		return 1;
	}
	fprintf(stderr, "survey: queued message for %s\n", name);
	for (;;) pause();
}
