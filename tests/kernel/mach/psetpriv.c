// An ordinary task can query its default set but cannot obtain its control port.
#include <mach/mach.h>
#include <stdio.h>

int main(void) {
	mach_port_t host = mach_host_self(), task = mach_task_self();
	processor_set_name_t name = MACH_PORT_NULL;
	processor_set_t ctl = MACH_PORT_NULL;
	kern_return_t kr = processor_set_default(host, &name);
	printf("default %d valid %d\n", kr, MACH_PORT_VALID(name));
	if (kr) return 1;
	printf("wrong host %d\n", host_processor_set_priv(task, name, &ctl));
	printf("wrong set %d\n", host_processor_set_priv(host, task, &ctl));
	printf("null set %d\n", host_processor_set_priv(host, MACH_PORT_NULL, &ctl));
	printf("default set %d\n", host_processor_set_priv(host, name, &ctl));
	// A name right is never a control right, even for the default set.
	task_array_t tasks = NULL;
	mach_msg_type_number_t count = 0;
	printf("tasks via name %d\n", processor_set_tasks(name, &tasks, &count));
	for (unsigned flavor = 0; flavor <= 4; ++flavor)
		printf("flavor %u via name %d\n", flavor,
		       processor_set_tasks_with_flavor(name, flavor, &tasks, &count));
	mach_port_deallocate(task, name);
	mach_port_deallocate(task, host);
	return 0;
}
