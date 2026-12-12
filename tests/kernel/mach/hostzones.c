// The zone and memory interfaces require host ports. A single named
// zone requires the privileged host port, even for a nonexistent name.
#include <mach/mach.h>
#include <stdio.h>

int main(void) {
	mach_zone_name_array_t names = NULL;
	mach_zone_info_array_t zones = NULL;
	mach_memory_info_array_t info = NULL;
	mach_msg_type_number_t n = 0, z = 0, m = 0;
	mach_zone_info_t one;
	mach_port_t task = mach_task_self(), host = mach_host_self();
	mach_zone_name_t missing = {"no-such-zone"};
	printf("memory on task %d\n", mach_memory_info(task, &names, &n, &zones, &z, &info, &m));
	printf("zones on task %d\n", mach_zone_info(task, &names, &n, &zones, &z));
	printf("named on task %d\n", mach_zone_info_for_zone(task, missing, &one));
	printf("named on host %d\n", mach_zone_info_for_zone(host, missing, &one));
	printf("empty on host %d\n", mach_zone_info_for_zone(host, (mach_zone_name_t){0}, &one));
	return 0;
}
