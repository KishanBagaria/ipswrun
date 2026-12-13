// Named and largest zone queries require the privileged host port.
// Release kernels disable zone logging even before checking the host.
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>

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
	// Redacted results have a count and element size, but no allocation
	// history. Neither zone count nor instantaneous usage is constant.
	kern_return_t kr = mach_memory_info(host, &names, &n, &zones, &z, &info, &m);
	printf("memory on host %d\n", kr);
	if (kr == KERN_SUCCESS) {
		int ports = 0, redacted = 1, managed = 0, wired = 0, pte = 0;
		for (unsigned i = 0; i < n && i < z; i++) {
			if (!strcmp(names[i].mzn_name, "ipc ports"))
				ports = zones[i].mzi_count && zones[i].mzi_elem_size;
			if (zones[i].mzi_cur_size || zones[i].mzi_max_size || zones[i].mzi_alloc_size ||
			    zones[i].mzi_sum_size || zones[i].mzi_collectable) redacted = 0;
		}
		for (unsigned i = 0; i < m; i++) {
			if ((info[i].flags & 0xff) == 3 && info[i].site == 0) managed = info[i].size != 0;
			if ((info[i].flags & 0xff) == 3 && info[i].site == 2) wired = info[i].size != 0;
			if ((info[i].flags & 0xff) == 0 && info[i].site == 11 && info[i].tag == 11) pte = info[i].size != 0;
		}
		printf("paired %d ports %d redacted %d managed %d wired %d pte %d\n",
		    n == z && n != 0, ports, redacted, managed, wired, pte);
	}
	kr = mach_zone_info(host, &names, &n, &zones, &z);
	printf("zones on host %d\n", kr);
	if (kr == KERN_SUCCESS) printf("paired %d\n", n == z && n != 0);
	return 0;
}
