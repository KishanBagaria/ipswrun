// mach_port_names: every name a task has for a right, and what kind each is, which
// launchservicesd asks of itself. Which names a process has differs from one run to the next,
// so what is said is whether those it made are among them, each as mach_port_type says it.
#include <mach/mach.h>
#include <mach/semaphore.h>
#include <stdio.h>

static mach_port_name_t *names;
static mach_port_type_t *types;
static mach_msg_type_number_t count, typed;

static int list(void) {
	if (names) {
		vm_deallocate(mach_task_self(), (vm_address_t)names, count * sizeof *names);
		vm_deallocate(mach_task_self(), (vm_address_t)types, typed * sizeof *types);
	}
	names = 0, types = 0;
	return mach_port_names(mach_task_self(), &names, &count, &types, &typed);
}

static void find(const char *what, mach_port_name_t name) {
	for (mach_msg_type_number_t i = 0; i < count; i++)
		if (names[i] == name) {
			printf("%s: among them, as %#x\n", what, types[i]);
			return;
		}
	printf("%s: not among them\n", what);
}

int main(void) {
	mach_port_t self = mach_task_self(), receive = 0, both = 0, set = 0, dead = 0, once = 0, was = 0;
	semaphore_t sem = 0;
	mach_msg_type_name_t got;
	mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &receive);
	mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &both);
	mach_port_insert_right(self, both, both, MACH_MSG_TYPE_MAKE_SEND);
	mach_port_allocate(self, MACH_PORT_RIGHT_PORT_SET, &set);
	mach_port_allocate(self, MACH_PORT_RIGHT_DEAD_NAME, &dead);
	mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &was);
	mach_port_extract_right(self, receive, MACH_MSG_TYPE_MAKE_SEND_ONCE, &once, &got);
	semaphore_create(self, &sem, SYNC_POLICY_FIFO, 0);
	int r = list();
	printf("the names of its own task: %d, as many kinds as names: %d, some: %d\n", r, count == typed, count > 6);
	int ordered = 1, agree = 1;
	for (mach_msg_type_number_t i = 0; i < count; i++) {
		mach_port_type_t type = 0;
		if (i && names[i] >> 8 <= names[i - 1] >> 8)
			ordered = 0;
		if (mach_port_type(self, names[i], &type) || type != types[i])
			agree = 0;
	}
	printf("in the order of their places: %d; each of the kind mach_port_type says: %d\n", ordered, agree);
	find("its task", self);
	find("the bootstrap port", bootstrap_port);
	find("a port it receives on", receive);
	find("one it may send to too", both);
	find("a set of ports", set);
	find("a dead name", dead);
	find("a right to send once", once);
	find("a semaphore", sem);
	find("no name", 0);
	printf("how many of each kind of right a semaphore's name is:");
	for (mach_port_right_t kind = MACH_PORT_RIGHT_SEND; kind <= MACH_PORT_RIGHT_DEAD_NAME + 1; kind++) {
		mach_port_urefs_t refs = 99;
		r = mach_port_get_refs(self, sem, kind, &refs);
		printf(" %d", r ? -r : (int)refs);
	}
	printf("\n");
	mach_msg_type_number_t before = count;
	mach_port_mod_refs(self, was, MACH_PORT_RIGHT_RECEIVE, -1);
	r = list();
	printf("with a port given up: %d, one fewer: %d\n", r, count == before - 1);
	find("the port given up", was);
	r = mach_port_names(MACH_PORT_NULL, &names, &count, &types, &typed);
	printf("of no task: %#x\n", r);
	r = mach_port_names(receive, &names, &count, &types, &typed);
	printf("of a port that is no task: %#x\n", r);
	return 0;
}
