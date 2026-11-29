//go:build linux && arm64

package emulator

/*
#cgo LDFLAGS: -lrt
#include "kvm_linux_arm64.h"
#include <errno.h>
*/
import "C"

import (
	"fmt"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func currentThreadID() uint64 { return uint64(unix.Gettid()) }

type kvmBackend struct {
	kvm        *C.ipswrun_kvm
	kickSignal C.int
	deadlineNS uint64

	mu      sync.Mutex
	running bool
	kicked  bool
}

func newVMBackend() (vmBackend, error) {
	// Pin the vCPU worker thread to the fastest homogeneous CPU cluster on big.LITTLE / DynamIQ hosts.
	if cluster := detectPreferredCPUCluster("/sys/devices/system/cpu"); len(cluster) > 0 {
		cpus := make([]C.int, len(cluster))
		for i, id := range cluster {
			cpus[i] = C.int(id)
		}
		_ = C.ipswrun_kvm_pin_cpus(&cpus[0], C.size_t(len(cpus)))
	}

	var kickSig C.int
	if rc, err := C.ipswrun_kvm_setup_worker(&kickSig); rc != 0 {
		return nil, fmt.Errorf("kvm worker signal setup: %w", err)
	}
	var errBuf [256]C.char
	kvm := C.ipswrun_kvm_create(kickSig, &errBuf[0], C.size_t(len(errBuf)))
	if kvm == nil {
		msg := C.GoString(&errBuf[0])
		if msg == "" {
			msg = "initialization failed"
		}
		return nil, fmt.Errorf("kvm: %s", msg)
	}
	return &kvmBackend{kvm: kvm, kickSignal: kickSig}, nil
}

func (b *kvmBackend) ipaBits() int        { return int(C.ipswrun_kvm_ipa_bits(b.kvm)) }
func (b *kvmBackend) maxMemslots() uint32 { return uint32(C.ipswrun_kvm_max_memslots(b.kvm)) }

func (b *kvmBackend) mapRegion(slot uint32, ipa uint64, host unsafe.Pointer, size uint64) error {
	if rc, err := C.ipswrun_kvm_map_region(b.kvm, C.uint32_t(slot), C.uint64_t(ipa), host, C.uint64_t(size)); rc != 0 {
		return fmt.Errorf("kvm map region slot %d %#x+%#x: %w", slot, ipa, size, err)
	}
	return nil
}

func (b *kvmBackend) unmapRegion(slot uint32, ipa uint64, _ uint64) error {
	if rc, err := C.ipswrun_kvm_map_region(b.kvm, C.uint32_t(slot), C.uint64_t(ipa), nil, 0); rc != 0 {
		return fmt.Errorf("kvm unmap region slot %d %#x: %w", slot, ipa, err)
	}
	return nil
}

func (b *kvmBackend) getReg(id vmReg) uint64 {
	var v C.uint64_t
	if rc, err := C.ipswrun_kvm_get_core_reg(b.kvm, C.uint32_t(id), &v); rc != 0 {
		panic(stop{message: fmt.Sprintf("kvm get_reg %d: %v", id, err)})
	}
	return uint64(v)
}

func (b *kvmBackend) setReg(id vmReg, v uint64) {
	if rc, err := C.ipswrun_kvm_set_core_reg(b.kvm, C.uint32_t(id), C.uint64_t(v)); rc != 0 {
		panic(stop{message: fmt.Sprintf("kvm set_reg %d: %v", id, err)})
	}
}

func (b *kvmBackend) getSys(id vmSysReg) uint64 {
	var v C.uint64_t
	if rc, err := C.ipswrun_kvm_get_sys_reg(b.kvm, C.ipswrun_kvm_sysreg(id), &v); rc != 0 {
		panic(stop{message: fmt.Sprintf("kvm get_sys_reg %d: %v", id, err)})
	}
	return uint64(v)
}

func (b *kvmBackend) setSys(id vmSysReg, v uint64) {
	if rc, err := C.ipswrun_kvm_set_sys_reg(b.kvm, C.ipswrun_kvm_sysreg(id), C.uint64_t(v)); rc != 0 {
		panic(stop{message: fmt.Sprintf("kvm set_sys_reg %d: %v", id, err)})
	}
}

func (b *kvmBackend) icacheInvalidate(ptr unsafe.Pointer, size uintptr) {
	if size > 0 {
		C.ipswrun_kvm_icache_invalidate(ptr, C.size_t(size))
	}
}

func (b *kvmBackend) setDeadline(afterMicros uint64) {
	if afterMicros == 0 {
		b.deadlineNS = 0
		_ = C.ipswrun_kvm_set_deadline(b.kvm, 0)
		C.ipswrun_kvm_drain_kick(b.kickSignal)
		return
	}
	now := uint64(C.ipswrun_kvm_monotonic_ns())
	ns := afterMicros * 1000
	if afterMicros > (^uint64(0)-now)/1000 {
		b.deadlineNS = ^uint64(0)
	} else {
		b.deadlineNS = now + ns
	}
	_ = C.ipswrun_kvm_set_deadline(b.kvm, C.uint64_t(b.deadlineNS))
}

func (b *kvmBackend) deadlineExpired() bool {
	return b.deadlineNS != 0 && uint64(C.ipswrun_kvm_monotonic_ns()) >= b.deadlineNS
}

func (b *kvmBackend) run(guest bool) (vmExit, error) {
	if guest && b.deadlineExpired() {
		return vmExit{kind: vmExitInterrupted}, nil
	}
	b.mu.Lock()
	if guest && b.kicked {
		b.kicked = false
		b.mu.Unlock()
		return vmExit{kind: vmExitInterrupted}, nil
	}
	b.running = true
	b.mu.Unlock()

	var exit C.ipswrun_kvm_exit
	rc, err := C.ipswrun_kvm_run(b.kvm, &exit)

	b.mu.Lock()
	b.running = false
	wasKicked := b.kicked
	b.kicked = false
	b.mu.Unlock()
	if wasKicked || exit.kind == C.IPSWRUN_KVM_EXIT_INTR || (rc != 0 && (err == syscall.EINTR || err == syscall.EAGAIN)) {
		C.ipswrun_kvm_drain_kick(b.kickSignal)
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

func (b *kvmBackend) kick() {
	b.mu.Lock()
	b.kicked = true
	if b.running {
		C.ipswrun_kvm_kick(b.kvm)
	}
	b.mu.Unlock()
}
