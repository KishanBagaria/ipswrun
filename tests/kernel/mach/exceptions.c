// Mach exception ports (thread_set_exception_ports, thread_get_exception_ports,
// thread_swap_exception_ports, task_set_exception_ports, task_get_exception_ports) and real
// exception delivery (DEFAULT, STATE, STATE_IDENTITY, IDENTITY_PROTECTED,
// STATE_IDENTITY_PROTECTED, with and without MACH_EXCEPTION_CODES) plus KERN_FAILURE fallback
// to POSIX signals. Prints the same natively on macOS 27.2.1 as under ipswrun.
#include <mach/mach.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static mach_port_t exc_port;
static volatile int reply_kr = KERN_SUCCESS;
static volatile int skip_insn = 1;
static volatile int got_sig = 0;
static sigjmp_buf jb;

static void sig_handler(int sig) {
	got_sig = sig;
	siglongjmp(jb, sig);
}

static void *exc_server(void *arg) {
	(void)arg;
	for (;;) {
		struct {
			mach_msg_header_t hdr;
			uint8_t body[2048];
		} req;
		memset(&req, 0, sizeof req);
		if (mach_msg(&req.hdr, MACH_RCV_MSG, 0, sizeof req, exc_port, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL) != KERN_SUCCESS)
			break;

		uint8_t rep[2048];
		memset(rep, 0, sizeof rep);
		mach_msg_header_t *rh = (mach_msg_header_t *)rep;
		rh->msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REMOTE(req.hdr.msgh_bits), 0);
		rh->msgh_remote_port = req.hdr.msgh_remote_port;
		rh->msgh_local_port = MACH_PORT_NULL;
		rh->msgh_id = req.hdr.msgh_id + 100;

		NDR_record_t ndr = NDR_record;
		memcpy(rep + 24, &ndr, 8);
		int32_t retcode = reply_kr;
		memcpy(rep + 32, &retcode, 4);
		size_t rep_size = 36;

		int id = req.hdr.msgh_id;
		uint8_t *raw = (uint8_t *)&req;
		if (id == 2401 || id == 2405) {
			mach_port_t th = *(mach_port_t *)(raw + 28);
			mach_port_t tk = *(mach_port_t *)(raw + 40);
			uint32_t exc = *(uint32_t *)(raw + 60);
			uint32_t cnt = *(uint32_t *)(raw + 64);
			uint64_t c0 = id == 2405 ? *(uint64_t *)(raw + 68) : *(uint32_t *)(raw + 68);
			printf("  delivered id=%d exc=%u cnt=%u code0=%llu\n", id, exc, cnt, (unsigned long long)c0);
			if (retcode == KERN_SUCCESS && skip_insn) {
				arm_thread_state64_t st;
				mach_msg_type_number_t sc = ARM_THREAD_STATE64_COUNT;
				if (thread_get_state(th, ARM_THREAD_STATE64, (thread_state_t)&st, &sc) == KERN_SUCCESS) {
					__darwin_arm_thread_state64_set_pc_fptr(st, (void *)(__darwin_arm_thread_state64_get_pc(st) + 4));
					thread_set_state(th, ARM_THREAD_STATE64, (thread_state_t)&st, ARM_THREAD_STATE64_COUNT);
				}
			}
			mach_port_deallocate(mach_task_self(), th);
			mach_port_deallocate(mach_task_self(), tk);
		} else if (id == 2402 || id == 2406) {
			uint32_t exc = *(uint32_t *)(raw + 32);
			uint32_t cnt = *(uint32_t *)(raw + 36);
			int off = 40;
			uint64_t c0 = id == 2406 ? *(uint64_t *)(raw + off) : *(uint32_t *)(raw + off);
			off += cnt * (id == 2406 ? 8 : 4);
			uint32_t flavor = *(uint32_t *)(raw + off);
			uint32_t scnt = *(uint32_t *)(raw + off + 4);
			printf("  delivered id=%d exc=%u cnt=%u code0=%llu flavor=%u scnt=%u\n", id, exc, cnt, (unsigned long long)c0, flavor, scnt);
			if (retcode == KERN_SUCCESS) {
				memcpy(rep + 36, &flavor, 4);
				memcpy(rep + 40, &scnt, 4);
				memcpy(rep + 44, raw + off + 8, scnt * 4);
				if (skip_insn && flavor == ARM_THREAD_STATE64) {
					arm_thread_state64_t *st = (arm_thread_state64_t *)(rep + 44);
					__darwin_arm_thread_state64_set_pc_fptr(*st, (void *)(__darwin_arm_thread_state64_get_pc(*st) + 4));
				}
				rep_size = 44 + scnt * 4;
			}
		} else if (id == 2403 || id == 2407) {
			mach_port_t th = *(mach_port_t *)(raw + 28);
			mach_port_t tk = *(mach_port_t *)(raw + 40);
			uint32_t exc = *(uint32_t *)(raw + 60);
			uint32_t cnt = *(uint32_t *)(raw + 64);
			int off = 68;
			uint64_t c0 = id == 2407 ? *(uint64_t *)(raw + off) : *(uint32_t *)(raw + off);
			off += cnt * (id == 2407 ? 8 : 4);
			uint32_t flavor = *(uint32_t *)(raw + off);
			uint32_t scnt = *(uint32_t *)(raw + off + 4);
			printf("  delivered id=%d exc=%u cnt=%u code0=%llu flavor=%u scnt=%u\n", id, exc, cnt, (unsigned long long)c0, flavor, scnt);
			if (retcode == KERN_SUCCESS) {
				memcpy(rep + 36, &flavor, 4);
				memcpy(rep + 40, &scnt, 4);
				memcpy(rep + 44, raw + off + 8, scnt * 4);
				if (skip_insn && flavor == ARM_THREAD_STATE64) {
					arm_thread_state64_t *st = (arm_thread_state64_t *)(rep + 44);
					__darwin_arm_thread_state64_set_pc_fptr(*st, (void *)(__darwin_arm_thread_state64_get_pc(*st) + 4));
				}
				rep_size = 44 + scnt * 4;
			}
			mach_port_deallocate(mach_task_self(), th);
			mach_port_deallocate(mach_task_self(), tk);
		} else if (id == 2408 || id == 2410) {
			mach_port_t tok = *(mach_port_t *)(raw + 28);
			uint64_t tid = *(uint64_t *)(raw + 48);
			uint32_t exc = *(uint32_t *)(raw + 56);
			uint32_t cnt = *(uint32_t *)(raw + 60);
			uint64_t c0 = *(uint64_t *)(raw + 64);
			uint64_t c1 = *(uint64_t *)(raw + 72);
			printf("  delivered id=%d tok_valid=%d tid_nonzero=%d exc=%u cnt=%u code0=%llu code1=%#llx\n",
			       id, tok != MACH_PORT_NULL, tid != 0, exc, cnt, (unsigned long long)c0, (unsigned long long)c1);
			if (id == 2410 && retcode == KERN_SUCCESS) {
				uint32_t flavor = *(uint32_t *)(raw + 80);
				uint32_t scnt = *(uint32_t *)(raw + 84);
				memcpy(rep + 36, &flavor, 4);
				memcpy(rep + 40, &scnt, 4);
				memcpy(rep + 44, raw + 88, scnt * 4);
				if (skip_insn && flavor == ARM_THREAD_STATE64) {
					arm_thread_state64_t *st = (arm_thread_state64_t *)(rep + 44);
					__darwin_arm_thread_state64_set_pc_fptr(*st, (void *)(__darwin_arm_thread_state64_get_pc(*st) + 4));
				}
				rep_size = 44 + scnt * 4;
			}
			mach_port_deallocate(mach_task_self(), tok);
		}
		rh->msgh_size = (mach_msg_size_t)rep_size;
		mach_msg(rh, MACH_SEND_MSG, rh->msgh_size, 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	}
	return NULL;
}

__attribute__((noinline)) static void fault_unmapped(void) {
	volatile uint64_t *p = (volatile uint64_t *)0xbadULL;
	(void)*p;
}

__attribute__((noinline)) static void fault_ro(volatile uint32_t *p) {
	*p = 1;
}

__attribute__((noinline)) static void fault_brk(void) {
	__asm__ volatile("brk #0x42");
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &exc_port);
	mach_port_insert_right(mach_task_self(), exc_port, exc_port, MACH_MSG_TYPE_MAKE_SEND);
	pthread_t srv;
	pthread_create(&srv, NULL, exc_server, NULL);

	uint32_t *ro = mmap(NULL, 16384, PROT_READ, MAP_ANON | MAP_PRIVATE, -1, 0);

	// 1. STATE_IDENTITY | MACH_EXCEPTION_CODES: unmapped read, RO write, brk
	kern_return_t kr = thread_set_exception_ports(mach_thread_self(), EXC_MASK_BAD_ACCESS | EXC_MASK_BREAKPOINT, exc_port,
	                                              EXCEPTION_STATE_IDENTITY | MACH_EXCEPTION_CODES, ARM_THREAD_STATE64);
	printf("state_identity set: %d\n", kr);
	reply_kr = KERN_SUCCESS;
	skip_insn = 1;
	fault_unmapped();
	fault_ro(ro);
	fault_brk();
	printf("state_identity recovered: ok\n");

	// 2. DEFAULT (32-bit codes) on brk with thread_get_state/thread_set_state
	kr = thread_set_exception_ports(mach_thread_self(), EXC_MASK_BREAKPOINT, exc_port, EXCEPTION_DEFAULT, THREAD_STATE_NONE);
	printf("default set: %d\n", kr);
	fault_brk();
	printf("default recovered: ok\n");

	// 3. STATE | MACH_EXCEPTION_CODES on unmapped read + swap_exception_ports
	exception_mask_t masks[EXC_TYPES_COUNT];
	mach_msg_type_number_t mcnt = EXC_TYPES_COUNT;
	mach_port_t ports[EXC_TYPES_COUNT];
	exception_behavior_t behs[EXC_TYPES_COUNT];
	thread_state_flavor_t flavs[EXC_TYPES_COUNT];
	kr = thread_swap_exception_ports(mach_thread_self(), EXC_MASK_BAD_ACCESS, exc_port,
	                                 EXCEPTION_STATE | MACH_EXCEPTION_CODES, ARM_THREAD_STATE64, masks, &mcnt, ports, behs, flavs);
	printf("swap bad_access: %d old_cnt=%u old_beh=%#x\n", kr, mcnt, mcnt > 0 ? behs[0] : 0);
	fault_unmapped();
	printf("state recovered: ok\n");

	// 4. IDENTITY_PROTECTED (2408) with KERN_FAILURE -> fallback to SIGSEGV
	signal(SIGSEGV, sig_handler);
	kr = thread_set_exception_ports(mach_thread_self(), EXC_MASK_BAD_ACCESS, exc_port,
	                                EXCEPTION_IDENTITY_PROTECTED | MACH_EXCEPTION_CODES, ARM_EXCEPTION_STATE64);
	printf("identity_protected set: %d\n", kr);
	reply_kr = KERN_FAILURE;
	got_sig = 0;
	if (sigsetjmp(jb, 1) == 0)
		fault_unmapped();
	printf("identity_protected fallback sig: %d\n", got_sig);

	// 5. STATE_IDENTITY_PROTECTED (2410) recovery
	kr = thread_set_exception_ports(mach_thread_self(), EXC_MASK_BAD_ACCESS, exc_port,
	                                EXCEPTION_STATE_IDENTITY_PROTECTED | MACH_EXCEPTION_CODES, ARM_THREAD_STATE64);
	printf("state_identity_protected set: %d\n", kr);
	reply_kr = KERN_SUCCESS;
	fault_unmapped();
	printf("state_identity_protected recovered: ok\n");

	// 6. Clear thread port, register task exception port, recover via task port
	thread_set_exception_ports(mach_thread_self(), EXC_MASK_BAD_ACCESS, MACH_PORT_NULL, EXCEPTION_DEFAULT, THREAD_STATE_NONE);
	kr = task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, exc_port,
	                              EXCEPTION_STATE | MACH_EXCEPTION_CODES, ARM_THREAD_STATE64);
	printf("task set: %d\n", kr);
	mcnt = EXC_TYPES_COUNT;
	kr = task_get_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, masks, &mcnt, ports, behs, flavs);
	printf("task get: %d cnt=%u port_match=%d beh=%#x flav=%u\n",
	       kr, mcnt, mcnt > 0 && ports[0] == exc_port, mcnt > 0 ? behs[0] : 0, mcnt > 0 ? flavs[0] : 0);
	fault_unmapped();
	printf("task recovered: ok\n");

	return 0;
}
