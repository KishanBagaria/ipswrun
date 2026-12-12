// Exercise thread-local voucher binding. The PMI probe uses an invalid
// counter and cannot start or stop performance sampling.
#include <errno.h>
#include <mach/mach.h>
#include <mach/mach_voucher.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static int call(uint64_t cmd, uint64_t arg) {
	int r = syscall(451, cmd, arg, 0, 0, 0, 0);
	return r == -1 ? errno : 0;
}

static mach_port_t voucher, main_thread;

static void show(const char *what, uint32_t which) {
	mach_port_t got = 0;
	int r = thread_get_mach_voucher(mach_thread_self(), which, &got);
	printf("%s: %d null %d same %d\n", what, r, got == 0, got == voucher);
	if (got) mach_port_deallocate(mach_task_self(), got);
}

static void *worker(void *unused) {
	printf("set other %d\n", thread_set_mach_voucher(main_thread, MACH_PORT_NULL));
	printf("worker clear %d\n", call(2, 0));
	show("worker", 0);
	return NULL;
}

int main(void) {
	setbuf(stdout, NULL);
	printf("unknown %d timer %d invalid PMI %d\n", call(0, 0), call(1, 0), call(3, UINT32_MAX));
	printf("high command %d\n", call((1ull<<32)|2, 0));
	mach_port_t task = mach_task_self(), self = mach_thread_self();
	main_thread = self;
	printf("clear %d task %d dead %d unknown %d\n", call(2, 0), call(2, task), call(2, MACH_PORT_DEAD), call(2, 0x12345678));
	unsigned char buf[sizeof(mach_voucher_attr_recipe_data_t)+1] = {0};
	mach_voucher_attr_recipe_t recipe = (void *)buf;
	recipe->key = MACH_VOUCHER_ATTR_KEY_USER_DATA;
	recipe->command = MACH_VOUCHER_ATTR_USER_DATA_STORE;
	recipe->content_size = 1;
	recipe->content[0] = 42;
	int kr = host_create_mach_voucher(mach_host_self(), buf, sizeof buf, &voucher);
	printf("create %d nonzero %d\n", kr, voucher != 0);
	if (kr || !voucher) return 1;
	show("before", 0);
	printf("bind %d\n", call(2, voucher));
	show("after", 0);
	show("other selector", UINT32_MAX);
	printf("invalid bind %d\n", call(2, self));
	show("unchanged", 0);
	pthread_t th;
	if (pthread_create(&th, NULL, worker, NULL)) return 2;
	pthread_join(th, NULL);
	show("after worker", 0);
	printf("MIG clear %d\n", thread_set_mach_voucher(self, MACH_PORT_NULL));
	show("cleared", 0);
	printf("MIG set %d\n", thread_set_mach_voucher(self, voucher));
	show("set", 0);
	mach_port_t old = MACH_PORT_NULL;
	printf("MIG swap %d\n", thread_swap_mach_voucher(self, MACH_PORT_NULL, &old));
	show("after swap", 0);
	printf("MIG task %d\n", thread_set_mach_voucher(self, task));
	show("after task", 0);
	mach_port_t dead;
	if (mach_port_allocate(task, MACH_PORT_RIGHT_DEAD_NAME, &dead)) return 3;
	if (call(2, voucher)) return 4;
	printf("dead name bind %d\n", call(2, dead));
	show("after dead bind", 0);
	printf("MIG dead name %d\n", thread_set_mach_voucher(self, dead));
	show("after dead name", 0);
	mach_port_deallocate(task, dead);
	printf("high name %d\n", call(2, (1ull<<32)|voucher));
	show("high bits", 0);
	mach_port_deallocate(task, voucher);
	mach_port_t got = 0;
	kr = thread_get_mach_voucher(self, 0, &got);
	printf("after last right %d nonzero %d\n", kr, got != 0);
	printf("reset %d\n", call(2, 0));
	if (got) mach_port_deallocate(task, got);
	return 0;
}
