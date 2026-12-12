// Observe cancellation before libc handles EINTR and consumes the mark.
#include <errno.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

static int error(int number, long a, long b) {
	register long x0 asm("x0") = a, x1 asm("x1") = b, x16 asm("x16") = number;
	asm volatile("mov x2, #0\n mov x3, #0\n mov x4, #0\n mov x5, #0\n mov x6, #0\n mov x7, #0\n"
	             "svc #0x80\n csel x0, x0, xzr, cs"
	             : "+r"(x0), "+r"(x1) : "r"(x16) : "x2","x3","x4","x5","x6","x7","cc","memory");
	return (int)x0;
}

static int waits[6];
static int before, disable, mark, again, kill, disabled, disabledRead, enable, nocancel, twice, after, consumed, remark, last;
static const int calls[] = {3,4,5,6,7,27,28,29,30,65,92,93,95,98,111,120,121,133,153,154,173,187,230,
                            260,261,271,315,330,394,447,448,449,463,540,541};
static int errors[sizeof calls / sizeof *calls];

static void *worker(void *arg) {
	mach_port_t port = pthread_mach_thread_np(pthread_self());
	before = error(333, 0, 0);
	disable = error(333, 2, 0);
	mark = error(332, port, 0);
	again = error(332, port, 0);
	kill = error(328, port, 0);
	disabled = error(333, 0, 0);
	disabledRead = error(3, -1, 0);
	enable = error(333, 1, 0);
	nocancel = error(396, -1, 0);
	for (unsigned i = 0; i < sizeof calls / sizeof *calls; i++)
		errors[i] = error(calls[i], -1, 0);
	int word = 1;
	for (int i = 0; i < 2; i++) {
		int call = i ? 544 : 515;
		waits[i*3] = error(call, 1, (long)&word);
		waits[i*3+1] = error(call, 0x20001, (long)&word);
		waits[i*3+2] = error(call, 0x1020001, (long)&word);
	}
	twice = error(3, -1, 0);
	consumed = error(333, 99, 0);
	after = error(3, -1, 0);
	remark = error(332, port, 0);
	last = error(333, 0, 0);
	return NULL;
}

int main(void) {
	pthread_t t;
	printf("invalid port %d task %d\n", error(332, 0, 0), error(332, mach_task_self(), 0));
	if (pthread_create(&t, NULL, worker, NULL) || pthread_join(t, NULL)) return 1;
	printf("before %d disable %d mark %d repeat %d kill %d disabled %d read %d enable %d nocancel %d\n",
	       before, disable, mark, again, kill, disabled, disabledRead, enable, nocancel);
	printf("calls:");
	for (unsigned i = 0; i < sizeof calls / sizeof *calls; i++)
		printf(" %d/%d", calls[i], errors[i]);
	printf("\nulock mismatches: %d %d %d, %d %d %d", waits[0], waits[1], waits[2], waits[3], waits[4], waits[5]);
	printf("\nrepeat read %d consume %d read %d remark %d last %d main %d\n",
	       twice, consumed, after, remark, last, error(333, 0, 0));
	return 0;
}
