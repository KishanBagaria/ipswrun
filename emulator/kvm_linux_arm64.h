#ifndef IPSWRUN_KVM_LINUX_ARM64_H
#define IPSWRUN_KVM_LINUX_ARM64_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct ipswrun_kvm_vm ipswrun_kvm_vm;
typedef struct ipswrun_kvm_vcpu ipswrun_kvm_vcpu;

typedef enum {
    IPSWRUN_KVM_EXIT_INTR = 0,
    IPSWRUN_KVM_EXIT_DEBUG = 1,
    IPSWRUN_KVM_EXIT_MMIO = 2,
    IPSWRUN_KVM_EXIT_OTHER = 3
} ipswrun_kvm_exit_kind;

typedef struct {
    ipswrun_kvm_exit_kind kind;
    uint32_t raw_reason;
    uint64_t syndrome;
    uint64_t detail;
} ipswrun_kvm_exit;

typedef enum {
    IPSWRUN_KVM_SYS_SP_EL0 = 0,
    IPSWRUN_KVM_SYS_TPIDR_EL0,
    IPSWRUN_KVM_SYS_TPIDRRO_EL0,
    IPSWRUN_KVM_SYS_ELR_EL1,
    IPSWRUN_KVM_SYS_SPSR_EL1,
    IPSWRUN_KVM_SYS_ESR_EL1,
    IPSWRUN_KVM_SYS_FAR_EL1,
    IPSWRUN_KVM_SYS_VBAR_EL1,
    IPSWRUN_KVM_SYS_TTBR0_EL1,
    IPSWRUN_KVM_SYS_TTBR1_EL1,
    IPSWRUN_KVM_SYS_TCR_EL1,
    IPSWRUN_KVM_SYS_MAIR_EL1,
    IPSWRUN_KVM_SYS_SCTLR_EL1,
    IPSWRUN_KVM_SYS_CPACR_EL1,
    IPSWRUN_KVM_SYS_ID_AA64MMFR0_EL1,
    IPSWRUN_KVM_SYS_CNTKCTL_EL1,
    IPSWRUN_KVM_SYS_ID_AA64ISAR0_EL1,
    IPSWRUN_KVM_SYS_ID_AA64PFR0_EL1,
    IPSWRUN_KVM_SYS_ID_AA64PFR1_EL1
} ipswrun_kvm_sysreg;

int ipswrun_kvm_setup_worker(int *kick_signal_out);
int ipswrun_kvm_pin_cpus(const int *cpus, size_t count);

ipswrun_kvm_vm *ipswrun_kvm_vm_create(char *err_buf, size_t err_buf_size);
void ipswrun_kvm_vm_destroy(ipswrun_kvm_vm *vm);
uint32_t ipswrun_kvm_ipa_bits(const ipswrun_kvm_vm *vm);
uint32_t ipswrun_kvm_max_memslots(const ipswrun_kvm_vm *vm);
uint32_t ipswrun_kvm_max_vcpus(const ipswrun_kvm_vm *vm);
int ipswrun_kvm_map_region(ipswrun_kvm_vm *vm, uint32_t slot, uint64_t ipa, void *host, uint64_t size);

ipswrun_kvm_vcpu *ipswrun_kvm_vcpu_create(ipswrun_kvm_vm *vm, uint32_t index, int kick_signal, char *err_buf, size_t err_buf_size);
void ipswrun_kvm_vcpu_destroy(ipswrun_kvm_vcpu *vcpu);
int ipswrun_kvm_get_core_reg(ipswrun_kvm_vcpu *vcpu, uint32_t id, uint64_t *value);
int ipswrun_kvm_set_core_reg(ipswrun_kvm_vcpu *vcpu, uint32_t id, uint64_t value);
int ipswrun_kvm_get_sys_reg(ipswrun_kvm_vcpu *vcpu, ipswrun_kvm_sysreg reg, uint64_t *value);
int ipswrun_kvm_set_sys_reg(ipswrun_kvm_vcpu *vcpu, ipswrun_kvm_sysreg reg, uint64_t value);
int ipswrun_kvm_run(ipswrun_kvm_vcpu *vcpu, ipswrun_kvm_exit *exit_out);
void ipswrun_kvm_kick(ipswrun_kvm_vcpu *vcpu);
void ipswrun_kvm_drain_kick(int kick_signal);
uint64_t ipswrun_kvm_monotonic_ns(void);
int ipswrun_kvm_set_deadline(ipswrun_kvm_vcpu *vcpu, uint64_t deadline_ns);
void ipswrun_kvm_icache_invalidate(void *addr, size_t size);

#endif
