// How many times a name is held, asked of a name whose port is gone (mach_port_get_refs): the
// rights to send that were held are then as many holds of a dead name, a right to send once is
// one, and of every other kind of right there are none; a kind there is not is refused. Destructing
// a name that is no more, or one held only to send, is refused too. It prints the same on a Mac as
// under ipswrun.
#include <mach/mach.h>
#include <stdio.h>

static void refs(const char *what, mach_port_t name) {
	printf("%s:", what);
	for (mach_port_right_t kind = 0; kind <= 7; kind++) {
		mach_port_urefs_t n = 99;
		kern_return_t kr = mach_port_get_refs(mach_task_self(), name, kind, &n);
		if (kr)
			printf(" %d: refused %d", kind, kr);
		else
			printf(" %d: %u", kind, n);
	}
	mach_port_type_t type = 0;
	kern_return_t kr = mach_port_type(mach_task_self(), name, &type);
	printf("; type %#x (%d)\n", type, kr);
}

int main(void) {
	mach_port_t task = mach_task_self(), port, once;
	mach_msg_type_name_t made;
	mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &port);
	mach_port_insert_right(task, port, port, MACH_MSG_TYPE_MAKE_SEND);
	mach_port_mod_refs(task, port, MACH_PORT_RIGHT_SEND, 2);
	refs("a port held to receive and three times to send", port);
	mach_port_mod_refs(task, port, MACH_PORT_RIGHT_RECEIVE, -1);
	refs("the same once the port is gone", port);
	printf("one hold of the dead name let go: %d\n", mach_port_mod_refs(task, port, MACH_PORT_RIGHT_DEAD_NAME, -1));
	refs("after that", port);
	printf("the rest let go by deallocating twice: %d %d\n", mach_port_deallocate(task, port), mach_port_deallocate(task, port));
	refs("a name that is no more", port);
	printf("destructing it: %#x\n", mach_port_destruct(task, port, 0, 0));

	mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &port);
	mach_port_extract_right(task, port, MACH_MSG_TYPE_MAKE_SEND_ONCE, &once, &made);
	refs("a right to send once", once);
	mach_port_mod_refs(task, port, MACH_PORT_RIGHT_RECEIVE, -1);
	refs("the same once the port is gone", once);
	mach_port_deallocate(task, once);

	mach_port_allocate(task, MACH_PORT_RIGHT_DEAD_NAME, &port);
	refs("a dead name that was made one", port);
	printf("destructing it: %#x\n", mach_port_destruct(task, port, 0, 0));
	return 0;
}
