// On a full queue the kernel copies a complex send back to its sender.
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma pack(push, 4)
struct message {
	mach_msg_header_t h;
	mach_msg_body_t body;
	mach_msg_port_descriptor_t send, once;
	mach_msg_ool_descriptor_t data;
	mach_msg_ool_ports_descriptor_t ports;
};
#pragma pack(pop)

static mach_port_t newport(void) {
	mach_port_t port, task = mach_task_self();
	if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &port) ||
	    mach_port_insert_right(task, port, port, MACH_MSG_TYPE_MAKE_SEND)) exit(1);
	return port;
}

static unsigned refs(mach_port_t port, mach_port_right_t right) {
	mach_port_urefs_t count;
	if (mach_port_get_refs(mach_task_self(), port, right, &count)) exit(2);
	return count;
}

static void attempt(unsigned timeout) {
	mach_port_t dest = newport(), carried = newport(), ports[] = {newport(), MACH_PORT_NULL};
	mach_port_limits_t limits = {.mpl_qlimit = 0};
	if (mach_port_set_attributes(mach_task_self(), dest, MACH_PORT_LIMITS_INFO,
	                             (mach_port_info_t)&limits, MACH_PORT_LIMITS_INFO_COUNT)) exit(3);
	char payload[] = "send return";
	struct message msg = {
		.h = {.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0),
		      .msgh_size = sizeof msg, .msgh_remote_port = dest, .msgh_id = 42},
		.body = {.msgh_descriptor_count = 4},
		.send = {.name = carried, .disposition = MACH_MSG_TYPE_COPY_SEND, .type = MACH_MSG_PORT_DESCRIPTOR},
		.once = {.name = carried, .disposition = MACH_MSG_TYPE_MAKE_SEND_ONCE, .type = MACH_MSG_PORT_DESCRIPTOR},
		.data = {.address = payload, .size = sizeof payload, .copy = MACH_MSG_VIRTUAL_COPY,
		         .type = MACH_MSG_OOL_DESCRIPTOR},
		.ports = {.address = ports, .count = 2, .copy = MACH_MSG_PHYSICAL_COPY,
		          .disposition = MACH_MSG_TYPE_COPY_SEND, .type = MACH_MSG_OOL_PORTS_DESCRIPTOR},
	};
	int kr = mach_msg(&msg.h, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof msg, 0,
	                  MACH_PORT_NULL, timeout, MACH_PORT_NULL);
	printf("timeout %u send %#x bits %#x dest %d refs %u\n", timeout, kr, msg.h.msgh_bits,
	       msg.h.msgh_remote_port == dest, refs(dest, MACH_PORT_RIGHT_SEND));
	if (kr != MACH_SEND_TIMED_OUT) exit(4);
	printf("inline %u same %d refs %u once %u fresh %d refs %u\n", msg.send.disposition,
	       msg.send.name == carried, refs(carried, MACH_PORT_RIGHT_SEND), msg.once.disposition,
	       msg.once.name != carried, refs(msg.once.name, MACH_PORT_RIGHT_SEND_ONCE));
	printf("data size %u copy %u deallocate %u fresh %d match %d\n", msg.data.size,
	       msg.data.copy, msg.data.deallocate, msg.data.address != payload,
	       msg.data.size == sizeof payload && !memcmp(msg.data.address, payload, sizeof payload));
	printf("ports %u count %u copy %u deallocate %u fresh %d match %d refs %u\n",
	       msg.ports.disposition, msg.ports.count, msg.ports.copy, msg.ports.deallocate,
	       msg.ports.address != ports, msg.ports.count == 2 && !memcmp(msg.ports.address, ports, sizeof ports),
	       refs(ports[0], MACH_PORT_RIGHT_SEND));
}

int main(void) {
	attempt(0);
	attempt(10);
	return 0;
}
