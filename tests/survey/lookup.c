// lookup <service>: looks a Mach service up and waits, which has launchd start the release's
// own daemon for it (--on-demand) as its plist says to. The daemon survey starts a daemon so.
#include <bootstrap.h>
#include <mach/mach.h>
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	mach_port_t port = MACH_PORT_NULL;
	kern_return_t r = bootstrap_look_up(bootstrap_port, argv[1], &port);
	fprintf(stderr, "lookup of %s: %d\n", argv[1], r);
	for (;;) pause();
}
