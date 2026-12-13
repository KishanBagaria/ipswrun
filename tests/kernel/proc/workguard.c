// VM protections on each side of the bottom of a dispatch worker's stack.
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

extern kern_return_t mach_vm_region(vm_map_read_t, mach_vm_address_t *, mach_vm_size_t *, vm_region_flavor_t, vm_region_info_t, mach_msg_type_number_t *, mach_port_t *);

static void probe(const char *label, mach_vm_address_t at) {
	mach_vm_address_t address = at;
	mach_vm_size_t size = 0;
	vm_region_basic_info_data_64_t info = {0};
	mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
	mach_port_t object = MACH_PORT_NULL;
	kern_return_t kr = mach_vm_region(mach_task_self(), &address, &size, VM_REGION_BASIC_INFO_64,
	                                  (vm_region_info_t)&info, &count, &object);
	printf("%s kr %d starts here %d one page %d protection %d\n", label, kr,
	       address == at, size == (mach_vm_size_t)getpagesize(), info.protection);
	if (object) mach_port_deallocate(mach_task_self(), object);
}

static void worker(void *done) {
	pthread_t thread = pthread_self();
	mach_vm_address_t bottom = (mach_vm_address_t)pthread_get_stackaddr_np(thread) - pthread_get_stacksize_np(thread);
	probe("guard", bottom - getpagesize());
	probe("stack", bottom);
	dispatch_semaphore_signal(done);
}

int main(void) {
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	dispatch_async_f(dispatch_get_global_queue(0, 0), done, worker);
	return dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5*NSEC_PER_SEC)) != 0;
}
