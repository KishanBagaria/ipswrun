// Maps memory into another process by its task's port (mach_vm_map of a task that is not the
// caller's): a copy of this process sends its task's port, and is given memory this one shares
// with it, a copy of the same, and memory of nothing, each of which it then reads and writes.
//
//   ipswrun latest tests/kernel/mach/mapother.c
#include <mach/mach.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

// The calls of <mach/mach_vm.h>, which an iPhone's SDK leaves out and its library has.
extern kern_return_t mach_vm_allocate(vm_map_t task, mach_vm_address_t *address, mach_vm_size_t size, int flags);
extern kern_return_t mach_vm_map(vm_map_t task, mach_vm_address_t *address, mach_vm_size_t size, mach_vm_offset_t mask, int flags, mem_entry_name_port_t object, memory_object_offset_t offset, boolean_t copy, vm_prot_t protection, vm_prot_t maximum, vm_inherit_t inheritance);

typedef struct {
	mach_msg_header_t header;
	mach_msg_body_t body;
	mach_msg_port_descriptor_t port;
} carrying;

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	mach_port_t mine = MACH_PORT_NULL, lookups = MACH_PORT_NULL;
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mine);
	mach_port_insert_right(mach_task_self(), mine, mine, MACH_MSG_TYPE_MAKE_SEND);
	task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &lookups);
	task_set_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, mine);
	int to[2], from[2];
	pipe(to);
	pipe(from);
	pid_t child = fork();
	if (child < 0) return 1;
	if (!child) {
		// The copy: sends its task's port, then for each address it is told reads what is there,
		// says it, and writes over it.
		mach_port_t parent = MACH_PORT_NULL;
		task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &parent);
		carrying m = {{MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), sizeof m, parent, 0, 0, 77}, {1}, {mach_task_self(), 0, 0, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_PORT_DESCRIPTOR}};
		kern_return_t sent = mach_msg(&m.header, MACH_SEND_MSG, sizeof m, 0, 0, 0, 0);
		write(from[1], &sent, sizeof sent);
		uint64_t at;
		while (read(to[0], &at, sizeof at) == sizeof at && at) {
			char found[16] = {0};
			memcpy(found, (char *)at, 15);
			memcpy((char *)at, "the copy's", 11);
			write(from[1], found, sizeof found);
		}
		_exit(0);
	}
	task_set_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, lookups);
	kern_return_t sent = -1;
	read(from[0], &sent, sizeof sent);
	printf("the copy sent its task's port: %#x\n", sent);
	if (sent) {
		kill(child, SIGKILL);
		return 0;
	}
	struct {
		carrying m;
		mach_msg_trailer_t trailer;
	} in;
	kern_return_t r = mach_msg(&in.m.header, MACH_RCV_MSG, 0, sizeof in, mine, 0, 0);
	mach_port_t other = in.m.port.name;
	mach_port_type_t type = 0;
	mach_port_type(mach_task_self(), other, &type);
	int pid = 0;
	kern_return_t whose = pid_for_task(other, &pid);
	printf("received: %d, a right to send %d, the process by it: %d, the copy %d\n", r, type == MACH_PORT_TYPE_SEND, whose, pid == child);

	// What is shared: a page of this process's, as an entry of memory.
	mach_vm_address_t page = 0;
	mach_vm_allocate(mach_task_self(), &page, vm_page_size, VM_FLAGS_ANYWHERE);
	strcpy((char *)page, "the first's");
	memory_object_size_t size = vm_page_size;
	mach_port_t entry = MACH_PORT_NULL;
	r = mach_make_memory_entry_64(mach_task_self(), &size, page, VM_PROT_READ | VM_PROT_WRITE, &entry, MACH_PORT_NULL);
	printf("an entry of a page: %d\n", r);
	const char *names[] = {"shared", "copied", "of nothing"};
	for (int i = 0; i < 3; i++) {
		mach_vm_address_t at = 0;
		r = mach_vm_map(other, &at, vm_page_size, 0, VM_FLAGS_ANYWHERE, i == 2 ? MACH_PORT_NULL : entry, 0, i == 1, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
		printf("memory %s, mapped into the copy: %d, somewhere %d", names[i], r, at != 0);
		if (r) {
			printf("\n");
			continue;
		}
		// It is the copy's and not this process's: this one has nothing new there that it can say.
		strcpy((char *)page, "the first's");
		uint64_t told = at;
		char found[16] = {0};
		write(to[1], &told, sizeof told);
		read(from[0], found, sizeof found);
		printf(", the copy found \"%s\", and after it wrote the first has \"%s\"\n", found, (char *)page);
	}
	// A place given, and one that is taken.
	mach_vm_address_t fixed = 0;
	mach_vm_map(other, &fixed, vm_page_size, 0, VM_FLAGS_ANYWHERE, MACH_PORT_NULL, 0, 0, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
	mach_vm_address_t again = fixed;
	r = mach_vm_map(other, &again, vm_page_size, 0, VM_FLAGS_FIXED, entry, 0, 0, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
	printf("at a place the copy has memory at: %d; ", r);
	r = mach_vm_map(other, &again, vm_page_size, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, entry, 0, 0, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
	printf("over it: %d, there %d\n", r, again == fixed);
	uint64_t done = 0;
	write(to[1], &done, sizeof done);
	waitpid(child, NULL, 0);
	mach_vm_address_t late = 0;
	printf("once the copy has ended: %#x\n", mach_vm_map(other, &late, vm_page_size, 0, VM_FLAGS_ANYWHERE, MACH_PORT_NULL, 0, 0, VM_PROT_READ, VM_PROT_READ, VM_INHERIT_NONE));
	return 0;
}
