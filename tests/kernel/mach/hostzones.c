// Named and largest zone queries require the privileged host port.
// Release kernels disable zone logging even before checking the host.
#include <mach/mach.h>
#include <stdio.h>

extern kern_return_t mach_zone_info_for_largest_zone(host_priv_t, mach_zone_name_t *, mach_zone_info_t *);
extern kern_return_t mach_zone_get_zlog_zones(host_priv_t, mach_zone_name_array_t *, mach_msg_type_number_t *);
extern kern_return_t mach_zone_get_btlog_records(host_priv_t, mach_zone_name_t, zone_btrecord_array_t *, mach_msg_type_number_t *);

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
	mach_zone_name_t largest;
	zone_btrecord_array_t records = NULL;
	printf("largest on task %d\n", mach_zone_info_for_largest_zone(task, &largest, &one));
	printf("largest on host %d\n", mach_zone_info_for_largest_zone(host, &largest, &one));
	printf("logged on task %d\n", mach_zone_get_zlog_zones(task, &names, &n));
	printf("logged on host %d\n", mach_zone_get_zlog_zones(host, &names, &n));
	printf("records on task %d\n", mach_zone_get_btlog_records(task, missing, &records, &m));
	printf("records on host %d\n", mach_zone_get_btlog_records(host, missing, &records, &m));
	return 0;
}
