//go:build linux && arm64

package emulator

/*
#cgo LDFLAGS: -lrt
#include "kvm_linux_arm64.h"
#include <errno.h>
#include <pthread.h>
*/
import "C"

import (
	"fmt"
	"sync"
	"syscall"
	"unsafe"
)

func currentThreadID() uint64 { return uint64(C.pthread_self()) }

type kvmHost struct {
	vm      *C.ipswrun_kvm_vm
	cluster []C.int
}

type kvmVCPU struct {
	vcpu       *C.ipswrun_kvm_vcpu
	kickSignal C.int
	deadlineNS uint64

	mu      sync.Mutex
	running bool
	kicked  bool
}

// vmProfiled fails where a CPU profile of this process keeps guests from running, which KVM's does not.
func vmProfiled() error { return nil }

func newVMHost() (vmHost, error) {
	var errBuf [256]C.char
	kvmVM := C.ipswrun_kvm_vm_create(&errBuf[0], C.size_t(len(errBuf)))
	if kvmVM == nil {
		msg := C.GoString(&errBuf[0])
		if msg == "" {
			msg = "initialization failed"
		}
		return nil, fmt.Errorf("kvm: %s", msg)
	}
	var cluster []C.int
	if ids := detectPreferredCPUCluster("/sys/devices/system/cpu"); len(ids) > 0 {
		cluster = make([]C.int, len(ids))
		for i, id := range ids {
			cluster[i] = C.int(id)
		}
	}
	return &kvmHost{vm: kvmVM, cluster: cluster}, nil
}

func (h *kvmHost) ipaBits() int        { return int(C.ipswrun_kvm_ipa_bits(h.vm)) }
func (h *kvmHost) maxMemslots() uint32 { return uint32(C.ipswrun_kvm_max_memslots(h.vm)) }
func (h *kvmHost) maxVCPUs() int       { return min(int(C.ipswrun_kvm_max_vcpus(h.vm)), vmMaxVCPUs) }

func (h *kvmHost) mapRegion(slot uint32, ipa uint64, host unsafe.Pointer, size uint64) error {
	if rc, err := C.ipswrun_kvm_map_region(h.vm, C.uint32_t(slot), C.uint64_t(ipa), host, C.uint64_t(size)); rc != 0 {
		return fmt.Errorf("kvm map region slot %d %#x+%#x: %w", slot, ipa, size, err)
	}
	return nil
}

func (h *kvmHost) unmapRegion(slot uint32, ipa uint64, _ uint64) error {
	if rc, err := C.ipswrun_kvm_map_region(h.vm, C.uint32_t(slot), C.uint64_t(ipa), nil, 0); rc != 0 {
		return fmt.Errorf("kvm unmap region slot %d %#x: %w", slot, ipa, err)
	}
	return nil
}

func (h *kvmHost) icacheInvalidate(ptr unsafe.Pointer, size uintptr) {
	if size > 0 {
		C.ipswrun_kvm_icache_invalidate(ptr, C.size_t(size))
	}
}

func (h *kvmHost) newVCPU(index int) (vmVCPUBackend, error) {
	// Pin each vCPU worker thread to the fastest homogeneous CPU cluster on big.LITTLE hosts.
	if len(h.cluster) > 0 {
		_ = C.ipswrun_kvm_pin_cpus(&h.cluster[0], C.size_t(len(h.cluster)))
	}
	var kickSig C.int
	if rc, err := C.ipswrun_kvm_setup_worker(&kickSig); rc != 0 {
		return nil, fmt.Errorf("kvm worker signal setup: %w", err)
	}
	var errBuf [256]C.char
	vcpu := C.ipswrun_kvm_vcpu_create(h.vm, C.uint32_t(index), kickSig, &errBuf[0], C.size_t(len(errBuf)))
	if vcpu == nil {
		msg := C.GoString(&errBuf[0])
		if msg == "" {
			msg = "vcpu initialization failed"
		}
		return nil, fmt.Errorf("kvm vcpu %d: %s", index, msg)
	}
	return &kvmVCPU{vcpu: vcpu, kickSignal: kickSig}, nil
}

func (v *kvmVCPU) getReg(id vmReg) uint64 {
	var val C.uint64_t
	if rc, err := C.ipswrun_kvm_get_core_reg(v.vcpu, C.uint32_t(id), &val); rc != 0 {
		panic(stop{message: fmt.Sprintf("kvm get_reg %d: %v", id, err)})
	}
	return uint64(val)
}

func (v *kvmVCPU) setReg(id vmReg, val uint64) {
	if rc, err := C.ipswrun_kvm_set_core_reg(v.vcpu, C.uint32_t(id), C.uint64_t(val)); rc != 0 {
		panic(stop{message: fmt.Sprintf("kvm set_reg %d: %v", id, err)})
	}
}

func (v *kvmVCPU) getSys(id vmSysReg) uint64 {
	var val C.uint64_t
	if rc, err := C.ipswrun_kvm_get_sys_reg(v.vcpu, C.ipswrun_kvm_sysreg(id), &val); rc != 0 {
		panic(stop{message: fmt.Sprintf("kvm get_sys_reg %d: %v", id, err)})
	}
	return uint64(val)
}

func (v *kvmVCPU) setSys(id vmSysReg, val uint64) {
	if rc, err := C.ipswrun_kvm_set_sys_reg(v.vcpu, C.ipswrun_kvm_sysreg(id), C.uint64_t(val)); rc != 0 {
		panic(stop{message: fmt.Sprintf("kvm set_sys_reg %d: %v", id, err)})
	}
}

func (v *kvmVCPU) setDeadline(afterMicros uint64) {
	if afterMicros == 0 {
		v.deadlineNS = 0
		_ = C.ipswrun_kvm_set_deadline(v.vcpu, 0)
		C.ipswrun_kvm_drain_kick(v.kickSignal)
		return
	}
	now := uint64(C.ipswrun_kvm_monotonic_ns())
	ns := afterMicros * 1000
	if afterMicros > (^uint64(0)-now)/1000 {
		v.deadlineNS = ^uint64(0)
	} else {
		v.deadlineNS = now + ns
	}
	_ = C.ipswrun_kvm_set_deadline(v.vcpu, C.uint64_t(v.deadlineNS))
}

func (v *kvmVCPU) deadlineExpired() bool {
	return v.deadlineNS != 0 && uint64(C.ipswrun_kvm_monotonic_ns()) >= v.deadlineNS
}

func (v *kvmVCPU) run(guest bool) (vmExit, error) {
	if guest && v.deadlineExpired() {
		return vmExit{kind: vmExitInterrupted}, nil
	}
	v.mu.Lock()
	if guest && v.kicked {
		v.kicked = false
		v.mu.Unlock()
		return vmExit{kind: vmExitInterrupted}, nil
	}
	v.running = true
	v.mu.Unlock()

	var exit C.ipswrun_kvm_exit
	rc, err := C.ipswrun_kvm_run(v.vcpu, &exit)

	v.mu.Lock()
	v.running = false
	wasKicked := v.kicked
	v.kicked = false
	v.mu.Unlock()
	if wasKicked || exit.kind == C.IPSWRUN_KVM_EXIT_INTR || (rc != 0 && (err == syscall.EINTR || err == syscall.EAGAIN)) {
		C.ipswrun_kvm_drain_kick(v.kickSignal)
	}

	if rc != 0 {
		if errno, ok := err.(syscall.Errno); ok && (errno == syscall.EINTR || errno == syscall.EAGAIN) {
			return vmExit{kind: vmExitInterrupted}, nil
		}
		return vmExit{}, fmt.Errorf("kvm run: %w", err)
	}

	switch exit.kind {
	case C.IPSWRUN_KVM_EXIT_INTR:
		return vmExit{kind: vmExitInterrupted}, nil
	case C.IPSWRUN_KVM_EXIT_DEBUG:
		return vmExit{kind: vmExitDebug, syndrome: uint64(exit.syndrome), detail: uint64(exit.detail)}, nil
	default:
		return vmExit{kind: vmExitOther, syndrome: uint64(exit.raw_reason), detail: uint64(exit.detail)}, nil
	}
}

func (v *kvmVCPU) kick() {
	v.mu.Lock()
	v.kicked = true
	if v.running {
		C.ipswrun_kvm_kick(v.vcpu)
	}
	v.mu.Unlock()
}
