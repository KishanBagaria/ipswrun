// Compare a fault reported through both forms of ARM_EXCEPTION_STATE64
// with the signal frame after the exception server declines to handle it.
#include <mach/exc.h>
#include <mach/mach.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/ucontext.h>
#include <unistd.h>

#define check(e) do { if (!(e)) { fprintf(stderr, "failed %s at %d\n", #e, __LINE__); exit(1); } } while (0)
static mach_port_t port;
static sigjmp_buf back;
static _Atomic int exception;
static arm_exception_state64_t es;
static arm_exception_state64_v2_t v2;
static uintptr_t expected;
static int sig, same, location;
static uint32_t esr;

static void *serve(void *arg) {
	for (;;) {
		struct {
			__Request__exception_raise_t req;
			mach_msg_max_trailer_t trailer;
		} msg;
		__Request__exception_raise_t *req = &msg.req;
		check(!mach_msg(&req->Head, MACH_RCV_MSG, 0, sizeof msg, port, 0, MACH_PORT_NULL));
		check(req->Head.msgh_id == 2401);
		mach_msg_type_number_t count = ARM_EXCEPTION_STATE64_COUNT;
		check(!thread_get_state(req->thread.name, ARM_EXCEPTION_STATE64, (thread_state_t)&es, &count));
		count = ARM_EXCEPTION_STATE64_V2_COUNT;
		check(!thread_get_state(req->thread.name, ARM_EXCEPTION_STATE64_V2, (thread_state_t)&v2, &count));
		exception = req->exception;
		check(!mach_port_deallocate(mach_task_self(), req->thread.name));
		check(!mach_port_deallocate(mach_task_self(), req->task.name));
		__Reply__exception_raise_t reply = {
			.Head.msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REMOTE(req->Head.msgh_bits), 0),
			.Head.msgh_remote_port = req->Head.msgh_remote_port,
			.Head.msgh_id = req->Head.msgh_id + 100,
			.NDR = NDR_record, .RetCode = KERN_FAILURE
		};
		check(!mach_msg(&reply.Head, MACH_SEND_MSG, sizeof reply, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL));
	}
}

static void caught(int s, siginfo_t *si, void *context) {
	mcontext_t m = ((ucontext_t *)context)->uc_mcontext;
	sig = s;
	esr = m->__es.__esr;
	uintptr_t pc = __darwin_arm_thread_state64_get_pc(m->__ss);
	location = m->__es.__far == expected && (uintptr_t)si->si_addr == (expected ? expected : pc);
	same = exception && es.__far == expected && es.__esr == esr && es.__exception == 0 &&
		m->__es.__exception == 0 && v2.__far == expected && v2.__esr == esr;
	siglongjmp(back, 1);
}

#define trial(name, addr, stmt) do { \
	exception = 0; expected = (uintptr_t)(addr); \
	if (!sigsetjmp(back, 1)) { stmt; exit(2); } \
	printf("%s exc %d signal %d esr %08x address %d match %d\n", \
		name, exception, sig, esr, location, same); \
} while (0)

int main(void) {
	setbuf(stdout, NULL);
	alarm(10);
	struct sigaction sa = {.sa_sigaction = caught, .sa_flags = SA_SIGINFO};
	check(!sigaction(SIGSEGV, &sa, NULL));
	check(!sigaction(SIGBUS, &sa, NULL));
	check(!sigaction(SIGILL, &sa, NULL));
	check(!sigaction(SIGTRAP, &sa, NULL));
	check(!mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port));
	check(!mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND));
	pthread_t server;
	check(!pthread_create(&server, NULL, serve, NULL));
	check(!thread_set_exception_ports(mach_thread_self(), EXC_MASK_BAD_ACCESS | EXC_MASK_BREAKPOINT | EXC_MASK_BAD_INSTRUCTION,
		port, EXCEPTION_DEFAULT, THREAD_STATE_NONE));

	volatile char *p = mmap(NULL, 16384, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
	check(p != MAP_FAILED);
	trial("read", 8, (void)*(volatile int *)8);
	trial("write", 8, *(volatile int *)8 = 3);
	trial("fetch", 8, ((void (*)(void))8)());
	uintptr_t tagged = ((uintptr_t)0x11 << 56) | 8;
	trial("tagged", tagged, (void)*(volatile int *)tagged);
	trial("tagged offset", tagged + 12, __asm__ volatile("ldr wzr, [%0, #12]" :: "r"(tagged) : "memory"));
	trial("tagged unscaled", tagged - 4, __asm__ volatile("stur wzr, [%0, #-4]" :: "r"(tagged) : "memory"));
	uintptr_t idx = ((uintptr_t)2 << 56) | 2;
	trial("tagged index", tagged + (idx << 3), __asm__ volatile("ldr xzr, [%0, %1, lsl #3]" :: "r"(tagged), "r"(idx) : "memory"));
	trial("tagged pair", tagged + 16, __asm__ volatile("ldp x0, x1, [%0, #16]" :: "r"(tagged) : "x0", "x1", "memory"));
	trial("tagged acquire", tagged, __asm__ volatile("ldar xzr, [%0]" :: "r"(tagged) : "memory"));
	void *pages = mmap(NULL, 32768, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
	check(pages != MAP_FAILED);
	(void)*(volatile char *)pages;
	uintptr_t end = (uintptr_t)pages + 16384;
	check(!munmap((void *)end, 16384));
	end |= (uintptr_t)0x11 << 56;
	trial("tagged crossing", end, __asm__ volatile("ldr xzr, [%0]" :: "r"(end - 4) : "memory"));
	trial("pair crossing", end, __asm__ volatile("ldp x0, x1, [%0]" :: "r"(end - 8) : "x0", "x1", "memory"));
	trial("vector crossing", end, __asm__ volatile("ldr q0, [%0]" :: "r"(end - 8) : "v0", "memory"));
	check(!munmap(pages, 16384));

	trial("cold write", p + 3, p[3] = 42);
	(void)p[0];
	trial("hot write", p + 3, p[3] = 42);
	trial("no exec", p, ((void (*)(void))p)());
	check(!mprotect((void *)p, 16384, PROT_NONE));
	trial("none read", p, (void)p[0]);
	trial("none write", p, p[0] = 42);
	trial("none fetch", p, ((void (*)(void))p)());
	check(!munmap((void *)p, 16384));
	trial("unmapped", p, (void)p[0]);
	// WnR is set for cache maintenance, but only DC ZVA writes.
	// Separate pages make every successful access a first touch.
	char *cold = mmap(NULL, 5 * 16384, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
	check(cold != MAP_FAILED);
	check(!sigsetjmp(back, 1));
#define cache(op, at) __asm__ volatile(op ", %0" :: "r"((uintptr_t)(at)) : "memory")
	cache("dc cvau", cold);
	cache("dc cvac", cold + 16384);
	cache("dc civac", cold + 2 * 16384);
	cache("ic ivau", cold + 3 * 16384);
	puts("cache on cold read-only pages");
	trial("dc zva cold", cold + 4 * 16384, cache("dc zva", cold + 4 * 16384));
	trial("dc zva hot", cold + 3, cache("dc zva", cold + 3));
	check(!mprotect(cold, 16384, PROT_NONE));
	trial("dc none", cold, cache("dc cvau", cold));
	trial("ic none", cold, cache("ic ivau", cold));
	check(!munmap(cold, 5 * 16384));
	trial("dc cvau", 8, cache("dc cvau", 8));
	trial("dc cvac", 8, cache("dc cvac", 8));
	trial("dc civac", 8, cache("dc civac", 8));
	trial("ic ivau", 8, cache("ic ivau", 8));
	trial("dc zva", 8, cache("dc zva", 8));
	trial("tagged cvau", tagged, cache("dc cvau", tagged));
	trial("tagged zva", tagged, cache("dc zva", tagged));

	// XNU arm/cpu_capabilities.h. The two data pages are readable
	// even for cache maintenance, but neither is writable or executable.
	const uintptr_t comm = 0xfffffc000, ro = 0xfffff4000;
	uint64_t caps = *(volatile uint64_t *)(comm + 0x10);
	// Use SYS so the iOS 14 assembler target accepts the optional operations.
	if (caps & (1ULL << 52))
		trial("dc cvap", 8, cache("sys #3, c7, c12, #1", 8));
	if (caps & (1ULL << 53))
		trial("dc cvadp", 8, cache("sys #3, c7, c13, #1", 8));
	check(!sigsetjmp(back, 1));
	cache("dc cvau", comm);
	cache("ic ivau", ro);
	trial("comm zva", comm, cache("dc zva", comm));
	trial("comm store", comm, *(volatile char *)comm = 0);
	trial("ro store", ro, *(volatile char *)ro = 0);
	trial("comm fetch", comm, ((void (*)(void))comm)());
	trial("ro fetch", ro, ((void (*)(void))ro)());

	trial("brk", 0, __asm__ volatile("brk #321"));
	trial("udf", 0, __asm__ volatile("udf #123"));
	trial("udf0", 0, __asm__ volatile("udf #0"));
	trial("gdb1", 0, __asm__ volatile(".long 0xe7ffdefe"));
	trial("gdb2", 0, __asm__ volatile(".long 0xe7ffdeff"));
#define amxSet "nop\nnop\nnop\n.long 0x00201220\n"
#define amxClr "nop\nnop\nnop\n.long 0x00201221\n"
#define amxFma ".long 0x00201140\n"
	trial("unset clear", 0, __asm__ volatile(amxClr));
	trial("unset compute", 0, __asm__ volatile(amxFma));
	trial("double set", 0, __asm__ volatile(amxSet amxSet));
	trial("double clear", 0, __asm__ volatile(amxClr amxClr));
	trial("after clear", 0, __asm__ volatile(amxFma));
	return 0;
}
