// mmap makes memory of no file that may be let be emptied when it is asked to with
// VM_FLAGS_PURGABLE where a descriptor would be, and gives it the tag asked there too; and
// mach_vm_region_recurse says how each kind of memory of no file is had (its share mode): never
// touched, a process's own, copied when written, or shared by more than one.
#include <errno.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern kern_return_t mach_vm_region_recurse(vm_map_read_t, mach_vm_address_t *, mach_vm_size_t *, natural_t *, vm_region_recurse_info_t, mach_msg_type_number_t *);
extern kern_return_t mach_vm_purgable_control(vm_map_t, mach_vm_address_t, vm_purgable_t, int *);

static struct vm_region_submap_info_64 region(void *p, mach_vm_size_t *size) {
	mach_vm_address_t address = (mach_vm_address_t)p;
	struct vm_region_submap_info_64 info = {0};
	natural_t depth = 0;
	mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
	mach_vm_region_recurse(mach_task_self(), &address, size, &depth, (vm_region_recurse_info_t)&info, &count);
	return info;
}

static int mode(void *p) {
	mach_vm_size_t size = 0;
	return region(p, &size).share_mode;
}

static void made(const char *what, int prot, int flags, int how, size_t length) {
	errno = 0;
	char *p = mmap(0, length, prot, flags, how, 0);
	if (p == MAP_FAILED) {
		printf("%s: %s\n", what, strerror(errno));
		return;
	}
	int state = 0;
	kern_return_t got = mach_vm_purgable_control(mach_task_self(), (mach_vm_address_t)p, VM_PURGABLE_GET_STATE, &state);
	mach_vm_size_t size = 0;
	struct vm_region_submap_info_64 info = region(p, &size);
	printf("%s: its state is asked %#x and is %d; %llu pages, tag %u, share mode %d, inherited %u", what, got, state, size / 0x4000, info.user_tag, info.share_mode, info.inheritance);
	if ((prot & (PROT_READ | PROT_WRITE)) == (PROT_READ | PROT_WRITE)) {
		p[0] = 7;
		state = VM_PURGABLE_VOLATILE;
		got = mach_vm_purgable_control(mach_task_self(), (mach_vm_address_t)p, VM_PURGABLE_SET_STATE, &state);
		printf("; let be emptied %#x, was %d", got, state);
		state = VM_PURGABLE_EMPTY;
		got = mach_vm_purgable_control(mach_task_self(), (mach_vm_address_t)p, VM_PURGABLE_SET_STATE, &state);
		printf("; emptied %#x, was %d", got, state);
		state = VM_PURGABLE_NONVOLATILE;
		got = mach_vm_purgable_control(mach_task_self(), (mach_vm_address_t)p, VM_PURGABLE_SET_STATE, &state);
		printf("; kept %#x, was %d, and its first byte is %d", got, state, p[0]);
	}
	printf("\n");
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	const int tag = 70 << 24, purgeable = 2;
	made("shared, to be emptied, tag 70", PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, tag | purgeable, 0x8000);
	made("private, to be emptied, tag 70", PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, tag | purgeable, 0x8000);
	made("private, to be emptied, no tag", PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, purgeable, 0x8000);
	made("shared, to be emptied, one byte", PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, purgeable, 1);
	made("shared, to be emptied, to read only", PROT_READ, MAP_ANON | MAP_SHARED, purgeable, 0x8000);
	made("private, to be emptied, to read only", PROT_READ, MAP_ANON | MAP_PRIVATE, purgeable, 0x8000);
	made("private, to be emptied, for nothing", PROT_NONE, MAP_ANON | MAP_PRIVATE, purgeable, 0x8000);
	made("shared, tag 70, not to be emptied", PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, tag, 0x8000);
	made("private, tag 70, not to be emptied", PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, tag, 0x8000);
	void *at = mmap(0, 0x10000, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	errno = 0;
	void *over = mmap(at, 0x8000, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE | MAP_FIXED, purgeable, 0);
	int state = 0;
	printf("to be emptied, over half of other memory: %s", over == MAP_FAILED ? strerror(errno) : "mapped");
	printf("; its state is asked %#x", mach_vm_purgable_control(mach_task_self(), (mach_vm_address_t)at, VM_PURGABLE_GET_STATE, &state));
	printf(", the other half's %#x\n", mach_vm_purgable_control(mach_task_self(), (mach_vm_address_t)at + 0x8000, VM_PURGABLE_GET_STATE, &state));

	// How memory of no file is had.
	char *shared = mmap(0, 0x8000, PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, -1, 0), *own = mmap(0, 0x8000, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	char *sharedEmptied = mmap(0, 0x8000, PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, purgeable, 0), *ownEmptied = mmap(0, 0x8000, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, purgeable, 0);
#define MODES mode(shared), mode(own), mode(sharedEmptied), mode(ownEmptied)
	printf("share modes, never touched: shared %d, private %d, shared to be emptied %d, private to be emptied %d\n", MODES);
	shared[0] = own[0] = sharedEmptied[0] = ownEmptied[0] = 1;
	printf("touched: shared %d, private %d, shared to be emptied %d, private to be emptied %d\n", MODES);
	int status, wake[2];
	pid_t child = fork();
	if (!child) {
		printf("in a copy of the process: shared %d, private %d, shared to be emptied %d, private to be emptied %d\n", MODES);
		_exit(0);
	}
	waitpid(child, &status, 0);
	printf("after the copy is gone: shared %d, private %d, shared to be emptied %d, private to be emptied %d\n", MODES);
	pipe(wake);
	if (!(child = fork())) {
		char byte;
		close(wake[1]);
		read(wake[0], &byte, 1);
		_exit(0);
	}
	close(wake[0]);
	printf("while another copy runs: shared %d, private %d, shared to be emptied %d, private to be emptied %d\n", MODES);
	close(wake[1]);
	waitpid(child, &status, 0);
	printf("after it: shared %d, private %d, shared to be emptied %d, private to be emptied %d\n", MODES);
	return 0;
}
