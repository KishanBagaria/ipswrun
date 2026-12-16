// Linux arm64 /dev/kvm shim using kernel UAPI macros directly.
#define _GNU_SOURCE
#include "kvm_linux_arm64.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef KVM_CAP_ARM_VM_IPA_SIZE
#define KVM_CAP_ARM_VM_IPA_SIZE 165
#endif

#ifndef KVM_VM_TYPE_ARM_IPA_SIZE
#define KVM_VM_TYPE_ARM_IPA_SIZE(ipa_bits) ((unsigned long)(ipa_bits) & 0xffUL)
#endif

#ifndef sigev_notify_thread_id
#ifdef __GLIBC__
#define sigev_notify_thread_id _sigev_un._tid
#else
#define sigev_notify_thread_id __sev_fields.__tid
#endif
#endif

#define CORE_REG(size, field) (KVM_REG_ARM64 | (size) | KVM_REG_ARM_CORE | KVM_REG_ARM_CORE_REG(field))

struct ipswrun_kvm_vm {
    int kvm_fd;
    int vm_fd;
    size_t run_size;
    uint32_t ipa_bits;
    uint32_t max_memslots;
    uint32_t max_vcpus;
};

struct ipswrun_kvm_vcpu {
    ipswrun_kvm_vm *vm;
    int vcpu_fd;
    struct kvm_run *run;
    pthread_t worker_thread;
    int kick_signal;
    timer_t deadline_timer;
    bool has_deadline_timer;
};

static void kick_signal_handler(int signo) {
    (void)signo;
}

static void set_error(char *buf, size_t size, int err, const char *step) {
    if (buf && size > 0) {
        if (err != 0) {
            snprintf(buf, size, "%s: %s", step, strerror(err));
        } else {
            snprintf(buf, size, "%s", step);
        }
    }
}

int ipswrun_kvm_setup_worker(int *kick_signal_out) {
    int sig = SIGUSR1;
#ifdef SIGRTMIN
    if (SIGRTMIN + 1 <= SIGRTMAX && SIGRTMIN + 1 <= 64) {
        sig = SIGRTMIN + 1;
    }
#endif
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = kick_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_ONSTACK; // Required by Go's runtime; omit SA_RESTART so KVM_RUN exits with EINTR.
    if (sigaction(sig, &sa, NULL) != 0) {
        return -1;
    }
    sigset_t block_set;
    sigemptyset(&block_set);
    sigaddset(&block_set, sig);
    if (pthread_sigmask(SIG_BLOCK, &block_set, NULL) != 0) {
        return -1;
    }
    if (kick_signal_out) {
        *kick_signal_out = sig;
    }
    return 0;
}

int ipswrun_kvm_pin_cpus(const int *cpus, size_t count) {
    if (!cpus || count == 0) {
        return 0;
    }
    int max_cpu = -1;
    for (size_t i = 0; i < count; i++) {
        if (cpus[i] < 0) {
            errno = EINVAL;
            return -1;
        }
        if (cpus[i] > max_cpu) {
            max_cpu = cpus[i];
        }
    }
    size_t num_cpus = (size_t)max_cpu + 1;
    cpu_set_t *set = CPU_ALLOC(num_cpus);
    if (!set) {
        errno = ENOMEM;
        return -1;
    }
    size_t set_size = CPU_ALLOC_SIZE(num_cpus);
    CPU_ZERO_S(set_size, set);
    for (size_t i = 0; i < count; i++) {
        CPU_SET_S((size_t)cpus[i], set_size, set);
    }
    int rc = sched_setaffinity(0, set_size, set);
    int saved = errno;
    CPU_FREE(set);
    errno = saved;
    return rc;
}

static int configure_signal_mask(int vcpu_fd, int kick_signal) {
    sigset_t current;
    if (pthread_sigmask(SIG_SETMASK, NULL, &current) != 0) {
        return -1;
    }
    sigdelset(&current, kick_signal);

    // Kernel checks len against kernel sizeof(sigset_t) (8 bytes on arm64), not glibc's 128-byte sigset_t.
    struct {
        struct kvm_signal_mask header;
        uint64_t mask;
    } ksm;
    memset(&ksm, 0, sizeof(ksm));
    ksm.header.len = 8;
    uint64_t bits = 0;
    for (int sig = 1; sig <= 64; sig++) {
        if (sigismember(&current, sig) == 1) {
            bits |= (1ULL << (sig - 1));
        }
    }
    ksm.mask = bits;
    return ioctl(vcpu_fd, KVM_SET_SIGNAL_MASK, &ksm.header);
}

ipswrun_kvm_vm *ipswrun_kvm_vm_create(char *err_buf, size_t err_buf_size) {
    if (err_buf && err_buf_size > 0) {
        err_buf[0] = '\0';
    }
    ipswrun_kvm_vm *vm = calloc(1, sizeof(*vm));
    if (!vm) {
        set_error(err_buf, err_buf_size, ENOMEM, "allocate KVM VM state");
        return NULL;
    }
    vm->kvm_fd = -1;
    vm->vm_fd = -1;

    vm->kvm_fd = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (vm->kvm_fd < 0) {
        set_error(err_buf, err_buf_size, errno, "open /dev/kvm");
        goto fail;
    }

    int api_version = ioctl(vm->kvm_fd, KVM_GET_API_VERSION, 0);
    if (api_version != KVM_API_VERSION) {
        set_error(err_buf, err_buf_size, api_version < 0 ? errno : ENOTSUP, "KVM_GET_API_VERSION mismatch");
        goto fail;
    }

    int debug_cap = ioctl(vm->kvm_fd, KVM_CHECK_EXTENSION, KVM_CAP_SET_GUEST_DEBUG);
    if (debug_cap <= 0) {
        set_error(err_buf, err_buf_size, debug_cap < 0 ? errno : ENOTSUP, "KVM_CAP_SET_GUEST_DEBUG unsupported");
        goto fail;
    }

    int ipa_cap = ioctl(vm->kvm_fd, KVM_CHECK_EXTENSION, KVM_CAP_ARM_VM_IPA_SIZE);
    unsigned long vm_type = 0;
    uint32_t ipa_bits = 40;
    if (ipa_cap > 0) {
        ipa_bits = ipa_cap > 48 ? 48u : (uint32_t)ipa_cap;
        if (ipa_bits < 32) {
            set_error(err_buf, err_buf_size, ENOTSUP, "KVM IPA size below 32 bits");
            goto fail;
        }
        vm_type = KVM_VM_TYPE_ARM_IPA_SIZE(ipa_bits);
    }
    vm->ipa_bits = ipa_bits;

    vm->vm_fd = ioctl(vm->kvm_fd, KVM_CREATE_VM, vm_type);
    if (vm->vm_fd < 0) {
        set_error(err_buf, err_buf_size, errno, "KVM_CREATE_VM");
        goto fail;
    }

    int memslots = ioctl(vm->vm_fd, KVM_CHECK_EXTENSION, KVM_CAP_NR_MEMSLOTS);
    if (memslots <= 0) {
        memslots = ioctl(vm->kvm_fd, KVM_CHECK_EXTENSION, KVM_CAP_NR_MEMSLOTS);
    }
    vm->max_memslots = memslots > 0 ? (uint32_t)memslots : 509u;

    int max_vcpus = ioctl(vm->vm_fd, KVM_CHECK_EXTENSION, KVM_CAP_MAX_VCPUS);
    if (max_vcpus <= 0) {
        max_vcpus = ioctl(vm->vm_fd, KVM_CHECK_EXTENSION, KVM_CAP_NR_VCPUS);
    }
    vm->max_vcpus = max_vcpus > 0 ? (uint32_t)max_vcpus : 64u;

    int run_size = ioctl(vm->kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0);
    if (run_size <= 0) {
        set_error(err_buf, err_buf_size, run_size < 0 ? errno : EINVAL, "KVM_GET_VCPU_MMAP_SIZE");
        goto fail;
    }
    vm->run_size = (size_t)run_size;
    return vm;

fail:
    ipswrun_kvm_vm_destroy(vm);
    return NULL;
}

void ipswrun_kvm_vm_destroy(ipswrun_kvm_vm *vm) {
    if (!vm) return;
    if (vm->vm_fd >= 0) close(vm->vm_fd);
    if (vm->kvm_fd >= 0) close(vm->kvm_fd);
    free(vm);
}

ipswrun_kvm_vcpu *ipswrun_kvm_vcpu_create(ipswrun_kvm_vm *vm, uint32_t index, int kick_signal, char *err_buf, size_t err_buf_size) {
    if (err_buf && err_buf_size > 0) {
        err_buf[0] = '\0';
    }
    ipswrun_kvm_vcpu *vcpu = calloc(1, sizeof(*vcpu));
    if (!vcpu) {
        set_error(err_buf, err_buf_size, ENOMEM, "allocate KVM vCPU state");
        return NULL;
    }
    vcpu->vm = vm;
    vcpu->vcpu_fd = -1;
    vcpu->run = MAP_FAILED;
    vcpu->worker_thread = pthread_self();
    vcpu->kick_signal = kick_signal;

    vcpu->vcpu_fd = ioctl(vm->vm_fd, KVM_CREATE_VCPU, (unsigned long)index);
    if (vcpu->vcpu_fd < 0) {
        set_error(err_buf, err_buf_size, errno, "KVM_CREATE_VCPU");
        goto fail;
    }

    struct kvm_vcpu_init init;
    memset(&init, 0, sizeof(init));
    if (ioctl(vm->vm_fd, KVM_ARM_PREFERRED_TARGET, &init) < 0) {
        set_error(err_buf, err_buf_size, errno, "KVM_ARM_PREFERRED_TARGET");
        goto fail;
    }
#if defined(KVM_CAP_ARM_PTRAUTH_ADDRESS) && defined(KVM_CAP_ARM_PTRAUTH_GENERIC) && \
    defined(KVM_ARM_VCPU_PTRAUTH_ADDRESS) && defined(KVM_ARM_VCPU_PTRAUTH_GENERIC)
    if (ioctl(vm->vm_fd, KVM_CHECK_EXTENSION, KVM_CAP_ARM_PTRAUTH_ADDRESS) > 0 &&
        ioctl(vm->vm_fd, KVM_CHECK_EXTENSION, KVM_CAP_ARM_PTRAUTH_GENERIC) > 0) {
        init.features[0] |= (1u << KVM_ARM_VCPU_PTRAUTH_ADDRESS) | (1u << KVM_ARM_VCPU_PTRAUTH_GENERIC);
    }
#endif
    if (ioctl(vcpu->vcpu_fd, KVM_ARM_VCPU_INIT, &init) < 0) {
        set_error(err_buf, err_buf_size, errno, "KVM_ARM_VCPU_INIT");
        goto fail;
    }

    struct kvm_guest_debug dbg;
    memset(&dbg, 0, sizeof(dbg));
    dbg.control = KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_USE_SW_BP;
    if (ioctl(vcpu->vcpu_fd, KVM_SET_GUEST_DEBUG, &dbg) < 0) {
        set_error(err_buf, err_buf_size, errno, "KVM_SET_GUEST_DEBUG");
        goto fail;
    }

    if (configure_signal_mask(vcpu->vcpu_fd, kick_signal) < 0) {
        set_error(err_buf, err_buf_size, errno, "KVM_SET_SIGNAL_MASK");
        goto fail;
    }

    struct sigevent sev;
    memset(&sev, 0, sizeof(sev));
    sev.sigev_notify = SIGEV_THREAD_ID;
    sev.sigev_signo = kick_signal;
    sev.sigev_notify_thread_id = (pid_t)syscall(SYS_gettid);
    if (timer_create(CLOCK_MONOTONIC, &sev, &vcpu->deadline_timer) != 0) {
        set_error(err_buf, err_buf_size, errno, "timer_create");
        goto fail;
    }
    vcpu->has_deadline_timer = true;

    vcpu->run = mmap(NULL, vm->run_size, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu->vcpu_fd, 0);
    if (vcpu->run == MAP_FAILED) {
        set_error(err_buf, err_buf_size, errno, "mmap kvm_run");
        goto fail;
    }

    return vcpu;

fail:
    ipswrun_kvm_vcpu_destroy(vcpu);
    return NULL;
}

void ipswrun_kvm_vcpu_destroy(ipswrun_kvm_vcpu *vcpu) {
    if (!vcpu) return;
    if (vcpu->has_deadline_timer) timer_delete(vcpu->deadline_timer);
    if (vcpu->run != MAP_FAILED && vcpu->vm && vcpu->vm->run_size > 0) munmap(vcpu->run, vcpu->vm->run_size);
    if (vcpu->vcpu_fd >= 0) close(vcpu->vcpu_fd);
    free(vcpu);
}

uint32_t ipswrun_kvm_ipa_bits(const ipswrun_kvm_vm *vm) { return vm ? vm->ipa_bits : 0; }
uint32_t ipswrun_kvm_max_memslots(const ipswrun_kvm_vm *vm) { return vm ? vm->max_memslots : 0; }
uint32_t ipswrun_kvm_max_vcpus(const ipswrun_kvm_vm *vm) { return vm ? vm->max_vcpus : 0; }

int ipswrun_kvm_map_region(ipswrun_kvm_vm *vm, uint32_t slot, uint64_t ipa, void *host, uint64_t size) {
    struct kvm_userspace_memory_region region;
    memset(&region, 0, sizeof(region));
    region.slot = slot;
    region.guest_phys_addr = ipa;
    region.memory_size = size;
    region.userspace_addr = (uint64_t)(uintptr_t)host;
    return ioctl(vm->vm_fd, KVM_SET_USER_MEMORY_REGION, &region);
}

static uint64_t core_reg_id(uint32_t id) {
    if (id <= 30) {
        return CORE_REG(KVM_REG_SIZE_U64, regs.regs[0]) + 2 * (uint64_t)id;
    }
    switch (id) {
    case 31: return CORE_REG(KVM_REG_SIZE_U64, regs.pc);
    case 32: return CORE_REG(KVM_REG_SIZE_U32, fp_regs.fpcr);
    case 33: return CORE_REG(KVM_REG_SIZE_U32, fp_regs.fpsr);
    case 34: return CORE_REG(KVM_REG_SIZE_U64, regs.pstate);
    default: return 0;
    }
}

static uint64_t sys_reg_id(ipswrun_kvm_sysreg reg) {
    switch (reg) {
    case IPSWRUN_KVM_SYS_SP_EL0:           return CORE_REG(KVM_REG_SIZE_U64, regs.sp);
    case IPSWRUN_KVM_SYS_TPIDR_EL0:        return ARM64_SYS_REG(3, 3, 13, 0, 2);
    case IPSWRUN_KVM_SYS_TPIDRRO_EL0:      return ARM64_SYS_REG(3, 3, 13, 0, 3);
    case IPSWRUN_KVM_SYS_ELR_EL1:          return CORE_REG(KVM_REG_SIZE_U64, elr_el1);
    case IPSWRUN_KVM_SYS_SPSR_EL1:         return CORE_REG(KVM_REG_SIZE_U64, spsr[KVM_SPSR_EL1]);
    case IPSWRUN_KVM_SYS_ESR_EL1:          return ARM64_SYS_REG(3, 0, 5, 2, 0);
    case IPSWRUN_KVM_SYS_FAR_EL1:          return ARM64_SYS_REG(3, 0, 6, 0, 0);
    case IPSWRUN_KVM_SYS_VBAR_EL1:         return ARM64_SYS_REG(3, 0, 12, 0, 0);
    case IPSWRUN_KVM_SYS_TTBR0_EL1:        return ARM64_SYS_REG(3, 0, 2, 0, 0);
    case IPSWRUN_KVM_SYS_TTBR1_EL1:        return ARM64_SYS_REG(3, 0, 2, 0, 1);
    case IPSWRUN_KVM_SYS_TCR_EL1:          return ARM64_SYS_REG(3, 0, 2, 0, 2);
    case IPSWRUN_KVM_SYS_MAIR_EL1:         return ARM64_SYS_REG(3, 0, 10, 2, 0);
    case IPSWRUN_KVM_SYS_SCTLR_EL1:        return ARM64_SYS_REG(3, 0, 1, 0, 0);
    case IPSWRUN_KVM_SYS_CPACR_EL1:        return ARM64_SYS_REG(3, 0, 1, 0, 2);
    case IPSWRUN_KVM_SYS_ID_AA64MMFR0_EL1: return ARM64_SYS_REG(3, 0, 0, 7, 0);
    case IPSWRUN_KVM_SYS_CNTKCTL_EL1:      return ARM64_SYS_REG(3, 0, 14, 1, 0);
    case IPSWRUN_KVM_SYS_ID_AA64ISAR0_EL1: return ARM64_SYS_REG(3, 0, 0, 6, 0);
    case IPSWRUN_KVM_SYS_ID_AA64PFR0_EL1:  return ARM64_SYS_REG(3, 0, 0, 4, 0);
    case IPSWRUN_KVM_SYS_ID_AA64PFR1_EL1:  return ARM64_SYS_REG(3, 0, 0, 4, 1);
    default: return 0;
    }
}

static int one_reg(ipswrun_kvm_vcpu *vcpu, unsigned long req, uint64_t id, void *val) {
    struct kvm_one_reg r = { .id = id, .addr = (uint64_t)(uintptr_t)val };
    return ioctl(vcpu->vcpu_fd, req, &r);
}

static int get_by_id(ipswrun_kvm_vcpu *vcpu, uint64_t id, uint64_t *value) {
    if ((id & KVM_REG_SIZE_MASK) != KVM_REG_SIZE_U32) {
        return one_reg(vcpu, KVM_GET_ONE_REG, id, value);
    }
    uint32_t narrow = 0;
    int rc = one_reg(vcpu, KVM_GET_ONE_REG, id, &narrow);
    *value = narrow;
    return rc;
}

static int set_by_id(ipswrun_kvm_vcpu *vcpu, uint64_t id, uint64_t value) {
    if ((id & KVM_REG_SIZE_MASK) != KVM_REG_SIZE_U32) {
        return one_reg(vcpu, KVM_SET_ONE_REG, id, &value);
    }
    uint32_t narrow = (uint32_t)value;
    return one_reg(vcpu, KVM_SET_ONE_REG, id, &narrow);
}

int ipswrun_kvm_get_core_reg(ipswrun_kvm_vcpu *vcpu, uint32_t id, uint64_t *value) {
    return get_by_id(vcpu, core_reg_id(id), value);
}

int ipswrun_kvm_set_core_reg(ipswrun_kvm_vcpu *vcpu, uint32_t id, uint64_t value) {
    return set_by_id(vcpu, core_reg_id(id), value);
}

int ipswrun_kvm_get_sys_reg(ipswrun_kvm_vcpu *vcpu, ipswrun_kvm_sysreg reg, uint64_t *value) {
    return get_by_id(vcpu, sys_reg_id(reg), value);
}

int ipswrun_kvm_set_sys_reg(ipswrun_kvm_vcpu *vcpu, ipswrun_kvm_sysreg reg, uint64_t value) {
    return set_by_id(vcpu, sys_reg_id(reg), value);
}

int ipswrun_kvm_run(ipswrun_kvm_vcpu *vcpu, ipswrun_kvm_exit *exit_out) {
    memset(exit_out, 0, sizeof(*exit_out));
    vcpu->run->immediate_exit = 0;

    int rc = ioctl(vcpu->vcpu_fd, KVM_RUN, 0);
    if (rc < 0) {
        if (errno == EINTR || errno == EAGAIN) {
            exit_out->kind = IPSWRUN_KVM_EXIT_INTR;
            exit_out->raw_reason = KVM_EXIT_INTR;
            return 0;
        }
        return -1;
    }

    uint32_t reason = vcpu->run->exit_reason;
    exit_out->raw_reason = reason;
    switch (reason) {
    case KVM_EXIT_INTR:
        exit_out->kind = IPSWRUN_KVM_EXIT_INTR;
        break;
    case KVM_EXIT_DEBUG: {
        exit_out->kind = IPSWRUN_KVM_EXIT_DEBUG;
        uint64_t syn = (uint64_t)vcpu->run->debug.arch.hsr;
#ifdef KVM_DEBUG_ARCH_HSR_HIGH_VALID
        if (vcpu->run->flags & KVM_DEBUG_ARCH_HSR_HIGH_VALID) {
            syn |= ((uint64_t)vcpu->run->debug.arch.hsr_high) << 32;
        }
#endif
        exit_out->syndrome = syn;
        exit_out->detail = vcpu->run->debug.arch.far;
        break;
    }
    case KVM_EXIT_MMIO:
        exit_out->kind = IPSWRUN_KVM_EXIT_MMIO;
        exit_out->detail = vcpu->run->mmio.phys_addr;
        break;
    default:
        exit_out->kind = IPSWRUN_KVM_EXIT_OTHER;
        break;
    }
    return 0;
}

void ipswrun_kvm_kick(ipswrun_kvm_vcpu *vcpu) {
    pthread_kill(vcpu->worker_thread, vcpu->kick_signal);
}

void ipswrun_kvm_drain_kick(int kick_signal) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, kick_signal);
    struct timespec zero = { 0, 0 };
    while (sigtimedwait(&set, NULL, &zero) > 0) {
    }
}

uint64_t ipswrun_kvm_monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int ipswrun_kvm_set_deadline(ipswrun_kvm_vcpu *vcpu, uint64_t deadline_ns) {
    struct itimerspec spec;
    memset(&spec, 0, sizeof(spec));
    spec.it_value.tv_sec = (time_t)(deadline_ns / 1000000000ULL);
    spec.it_value.tv_nsec = (long)(deadline_ns % 1000000000ULL);
    return timer_settime(vcpu->deadline_timer, TIMER_ABSTIME, &spec, NULL);
}

void ipswrun_kvm_icache_invalidate(void *addr, size_t size) {
    if (addr && size > 0) {
        __builtin___clear_cache((char *)addr, (char *)addr + size);
    }
}
