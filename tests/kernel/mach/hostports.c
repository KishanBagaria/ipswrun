// Distinguish the host and host-privileged send rights. Query only
// kernel ports and reserved slots, without contacting any service.
#include <mach/mach.h>
#include <mach/host_priv.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
	mach_port_t self = mach_host_self(), task = mach_task_self();
	mach_port_t io = 0, from_task = 0;
	if (host_get_io_main(self, &io) || task_get_special_port(task, TASK_HOST_PORT, &from_task))
		return 1;
	printf("task host same %d io distinct %d\n", from_task == self, io && io != self);
	int slots[] = {-1, 0, 1, 2, 3, 4, 7, 37};
	for (int i = 0; i < sizeof slots / sizeof *slots; i++) {
		mach_port_t port = MACH_PORT_NULL, again = MACH_PORT_NULL;
		int first = host_get_special_port(self, HOST_LOCAL_NODE, slots[i], &port);
		int next = host_get_special_port(self, 123, slots[i], &again);
		printf("slot %d errors %d %d port %s repeat %d\n", slots[i], first, next,
		    !port ? "none" : port == self ? "self" : port == io ? "io" : "other", again == port);
		if (port && slots[i] == HOST_PORT) {
			mach_port_t result = 0;
			printf("ordinary lookup %d\n", host_get_special_port(port, HOST_LOCAL_NODE, HOST_PRIV_PORT, &result));
			if (result) mach_port_deallocate(task, result);
		}
		if (port) mach_port_deallocate(task, port);
		if (again) mach_port_deallocate(task, again);
	}
	mach_port_deallocate(task, self);
	mach_port_deallocate(task, from_task);
	mach_port_deallocate(task, io);
	return 0;
}
