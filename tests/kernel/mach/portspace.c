// Compare a task's port-space usage with its own name list. Its initial
// rights and their indices depend on what loaded before main.
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern kern_return_t task_read_for_pid(mach_port_name_t, int, mach_port_name_t *);

static int check(mach_port_t read, ipc_info_space_basic_t *info) {
	mach_port_t self = mach_task_self();
	mach_port_name_array_t names;
	mach_port_type_array_t types;
	mach_msg_type_number_t n, nt;
	ipc_info_space_basic_t other;
	if (mach_port_space_basic_info(self, info) || mach_port_space_basic_info(read, &other) ||
	    memcmp(info, &other, sizeof other) || mach_port_names(self, &names, &n, &types, &nt)) return 1;
	int valid = n == info->iisb_table_inuse && n == nt;
	for (unsigned i = 0; i < n; i++)
		if ((names[i] >> 8) >= info->iisb_table_size) valid = 0;
	vm_deallocate(self, (vm_address_t)names, n * sizeof *names);
	vm_deallocate(self, (vm_address_t)types, nt * sizeof *types);
	return !valid;
}

int main(void) {
	mach_port_t self = mach_task_self(), read, ports[100];
	ipc_info_space_basic_t before, full, after;
	if (task_read_for_pid(self, getpid(), &read) || check(read, &before)) return 1;
	for (unsigned i = 0; i < 100; i++)
		if (mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &ports[i])) return 2;
	if (mach_port_insert_right(self, ports[0], ports[0], MACH_MSG_TYPE_MAKE_SEND) ||
	    check(read, &full)) return 3;
	if (mach_port_deallocate(self, ports[0])) return 4;
	for (unsigned i = 0; i < 100; i++)
		if (mach_port_mod_refs(self, ports[i], MACH_PORT_RIGHT_RECEIVE, -1)) return 5;
	if (check(read, &after)) return 6;
	printf("mask %#x, next %u, reserved %u %u\n", before.iisb_genno_mask,
	    before.iisb_table_next, before.iisb_reserved[0], before.iisb_reserved[1]);
	printf("100 new names including one with two rights: %u, table grew: %d\n",
	    full.iisb_table_inuse - before.iisb_table_inuse, full.iisb_table_size > before.iisb_table_size);
	printf("released names: %u, capacity retained: %d\n", full.iisb_table_inuse - after.iisb_table_inuse,
	    full.iisb_table_size == after.iisb_table_size);
	return 0;
}
