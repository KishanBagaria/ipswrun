//go:build darwin && arm64

package emulator

import (
	"fmt"
	"math/bits"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	hvDenied      = 0xfae94007
	hvUnsupported = 0xfae9400f
	hvNoDevice    = 0xfae94006

	hvExitCanceled  = 0
	hvExitException = 1
	hvExitVTimer    = 2

	hvSysCNTVCTL  = 0xdf19
	hvSysCNTVCVAL = 0xdf1a
)

// hvSysMap maps vmSysReg to Hypervisor.framework's hv_sys_reg_t values.
var hvSysMap = [...]uint32{
	vmSysSPEL0:       0xc208,
	vmSysTPIDR:       0xde82,
	vmSysTPIDRRO:     0xde83,
	vmSysELR:         0xc201,
	vmSysSPSR:        0xc200,
	vmSysESR:         0xc290,
	vmSysFAR:         0xc300,
	vmSysVBAR:        0xc600,
	vmSysTTBR0:       0xc100,
	vmSysTTBR1:       0xc101,
	vmSysTCR:         0xc102,
	vmSysMAIR:        0xc510,
	vmSysSCTLR:       0xc080,
	vmSysCPACR:       0xc082,
	vmSysIDAA64MMFR0: 0xc038,
	vmSysCNTKCTL:     0xc708,
}

// hvExit is hv_vcpu_exit_t.
type hvExit struct {
	reason       uint32
	_            uint32
	syndrome     uint64
	virtualAddr  uint64
	physicalAddr uint64
}

type hvTimebaseInfo struct {
	numer, denom uint32
}

// libcCall calls a C function of libSystem or Hypervisor.framework with up to three arguments,
// as package syscall calls libc, and blockingCall does it as one that may block, letting other
// goroutines run meanwhile. They are what golang.org/x/sys calls by the same names. A trap takes
// some ten calls to get and set registers and run the vCPU, and purego's SyscallN costs about four
// times as much for each, and a function it binds with RegisterFunc about a microsecond.
//
//go:linkname libcCall syscall.rawSyscall
func libcCall(fn, a1, a2, a3 uintptr) (r1, r2, err uintptr)

//go:linkname blockingCall syscall.syscall
func blockingCall(fn, a1, a2, a3 uintptr) (r1, r2, err uintptr)

var darwinSys struct {
	once         sync.Once
	machAbsTime  uintptr
	machTimebase func(*hvTimebaseInfo) int32
	icacheInval  uintptr
	osRelease    func(uintptr)
}

func initDarwinSys() {
	darwinSys.once.Do(func() {
		lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_LOCAL)
		if err != nil {
			panic(fmt.Sprintf("load libSystem: %v", err))
		}
		bind := func(name string, fn any) {
			addr, err := purego.Dlsym(lib, name)
			if err != nil {
				panic(fmt.Sprintf("libSystem has no %s: %v", name, err))
			}
			if raw, ok := fn.(*uintptr); ok {
				*raw = addr
			} else {
				purego.RegisterFunc(fn, addr)
			}
		}
		bind("mach_absolute_time", &darwinSys.machAbsTime)
		bind("mach_timebase_info", &darwinSys.machTimebase)
		bind("sys_icache_invalidate", &darwinSys.icacheInval)
		bind("os_release", &darwinSys.osRelease)
	})
}

// currentThreadID identifies the calling OS thread (threadid_darwin_arm64.s). vmDo asks it for
// every register a system call reads or writes, so it is a single instruction rather than a call
// of pthread_self through purego, which costs about a microsecond.
func currentThreadID() uint64

type hvfBackend struct {
	getRegFn, setRegFn, getSysFn, setSysFn, runFn uintptr
	vcpusExitFn, vtimerMaskFn                     uintptr
	vmMap                                         func(addr unsafe.Pointer, ipa uint64, size uintptr, flags uint64) int32
	vmUnmap                                       func(ipa uint64, size uintptr) int32

	vcpu         uint64
	exit         *hvExit
	ipaBitLen    int
	vtimerOffset uint64
	timebase     hvTimebaseInfo
	deadline     uint64 // 0 when disarmed
	scratch      uint64
}

func hvFormatErr(code int32, what string) error {
	u := uint32(code)
	switch u {
	case hvDenied:
		return fmt.Errorf("hypervisor %s: HV_DENIED (binary must be signed with com.apple.security.hypervisor)", what)
	case hvUnsupported, hvNoDevice:
		return fmt.Errorf("hypervisor %s: unsupported on this host (%#x)", what, u)
	default:
		return fmt.Errorf("hypervisor %s: %#x", what, u)
	}
}

func hvMust(r uintptr, what string) {
	if int32(r) != 0 {
		panic(stop{message: hvFormatErr(int32(r), what).Error()})
	}
}

func newVMBackend() (vmBackend, error) {
	initDarwinSys()
	lib, err := purego.Dlopen("/System/Library/Frameworks/Hypervisor.framework/Hypervisor", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, fmt.Errorf("load Hypervisor.framework: %w", err)
	}
	b := &hvfBackend{}
	var (
		vmCreate        func(config uintptr) int32
		vmDestroy       func() int32
		vcpuCreate      func(vcpu *uint64, exit **hvExit, config uintptr) int32
		trapDebug       func(vcpu uint64, enable bool) int32
		getVtimerOffset func(vcpu uint64, offset *uint64) int32
	)
	for name, to := range map[string]any{
		"hv_vcpu_get_reg":                   &b.getRegFn,
		"hv_vcpu_set_reg":                   &b.setRegFn,
		"hv_vcpu_get_sys_reg":               &b.getSysFn,
		"hv_vcpu_set_sys_reg":               &b.setSysFn,
		"hv_vcpu_run":                       &b.runFn,
		"hv_vm_create":                      &vmCreate,
		"hv_vm_destroy":                     &vmDestroy,
		"hv_vm_map":                         &b.vmMap,
		"hv_vm_unmap":                       &b.vmUnmap,
		"hv_vcpu_create":                    &vcpuCreate,
		"hv_vcpus_exit":                     &b.vcpusExitFn,
		"hv_vcpu_set_vtimer_mask":           &b.vtimerMaskFn,
		"hv_vcpu_set_trap_debug_exceptions": &trapDebug,
		"hv_vcpu_get_vtimer_offset":         &getVtimerOffset,
	} {
		addr, err := purego.Dlsym(lib, name)
		if err != nil {
			return nil, fmt.Errorf("Hypervisor.framework has no %s", name)
		}
		if raw, ok := to.(*uintptr); ok {
			*raw = addr
		} else {
			purego.RegisterFunc(to, addr)
		}
	}

	// Negotiate IPA width (hv_vm_config_* was added in macOS 13; fall back to default 36-bit on older macOS).
	var config uintptr
	ipaBits := 36
	if cfgCreateAddr, err := purego.Dlsym(lib, "hv_vm_config_create"); err == nil {
		var cfgCreate func() uintptr
		purego.RegisterFunc(&cfgCreate, cfgCreateAddr)
		config = cfgCreate()
		if getMaxAddr, err := purego.Dlsym(lib, "hv_vm_config_get_max_ipa_size"); err == nil {
			if setIPAAddr, err := purego.Dlsym(lib, "hv_vm_config_set_ipa_size"); err == nil {
				var getMax func(*uint32) int32
				var setIPA func(uintptr, uint32) int32
				purego.RegisterFunc(&getMax, getMaxAddr)
				purego.RegisterFunc(&setIPA, setIPAAddr)
				var maxBits uint32
				if getMax(&maxBits) == 0 && maxBits >= 36 {
					want := min(maxBits, uint32(40))
					if setIPA(config, want) == 0 {
						ipaBits = int(want)
					}
				}
			}
		}
		if ipaBits == 36 {
			if getDefAddr, err := purego.Dlsym(lib, "hv_vm_config_get_default_ipa_size"); err == nil {
				var getDef func(*uint32) int32
				purego.RegisterFunc(&getDef, getDefAddr)
				var defBits uint32
				if getDef(&defBits) == 0 && defBits >= 36 {
					ipaBits = int(defBits)
				}
			}
		}
	}

	if config != 0 {
		defer darwinSys.osRelease(config)
	}
	if r := vmCreate(config); r != 0 {
		return nil, hvFormatErr(r, "hv_vm_create")
	}
	if r := vcpuCreate(&b.vcpu, &b.exit, 0); r != 0 {
		_ = vmDestroy()
		return nil, hvFormatErr(r, "hv_vcpu_create")
	}
	if r := trapDebug(b.vcpu, true); r != 0 {
		_ = vmDestroy()
		return nil, hvFormatErr(r, "hv_vcpu_set_trap_debug_exceptions")
	}
	_ = getVtimerOffset(b.vcpu, &b.vtimerOffset)
	darwinSys.machTimebase(&b.timebase)
	if b.timebase.numer == 0 || b.timebase.denom == 0 {
		b.timebase = hvTimebaseInfo{numer: 125, denom: 3}
	}
	b.vtimerMask(true)
	b.ipaBitLen = ipaBits
	return b, nil
}

func (b *hvfBackend) ipaBits() int        { return b.ipaBitLen }
func (b *hvfBackend) maxMemslots() uint32 { return 1 << 20 } // HVF has no small fixed memslot table

func (b *hvfBackend) mapRegion(_ uint32, ipa uint64, host unsafe.Pointer, size uint64) error {
	if r := b.vmMap(host, ipa, uintptr(size), 7); r != 0 {
		return hvFormatErr(r, fmt.Sprintf("hv_vm_map %#x+%#x", ipa, size))
	}
	return nil
}

func (b *hvfBackend) unmapRegion(_ uint32, ipa uint64, size uint64) error {
	if r := b.vmUnmap(ipa, uintptr(size)); r != 0 {
		return hvFormatErr(r, fmt.Sprintf("hv_vm_unmap %#x+%#x", ipa, size))
	}
	return nil
}

func (b *hvfBackend) getReg(id vmReg) uint64 {
	r, _, _ := libcCall(b.getRegFn, uintptr(b.vcpu), uintptr(id), uintptr(unsafe.Pointer(&b.scratch)))
	hvMust(r, "get_reg")
	return b.scratch
}

func (b *hvfBackend) setReg(id vmReg, v uint64) {
	r, _, _ := libcCall(b.setRegFn, uintptr(b.vcpu), uintptr(id), uintptr(v))
	hvMust(r, "set_reg")
}

func (b *hvfBackend) getSysRaw(raw uint32) uint64 {
	r, _, _ := libcCall(b.getSysFn, uintptr(b.vcpu), uintptr(raw), uintptr(unsafe.Pointer(&b.scratch)))
	hvMust(r, "get_sys_reg")
	return b.scratch
}

func (b *hvfBackend) setSysRaw(raw uint32, v uint64) {
	r, _, _ := libcCall(b.setSysFn, uintptr(b.vcpu), uintptr(raw), uintptr(v))
	hvMust(r, "set_sys_reg")
}

func (b *hvfBackend) getSys(id vmSysReg) uint64    { return b.getSysRaw(hvSysMap[id]) }
func (b *hvfBackend) setSys(id vmSysReg, v uint64) { b.setSysRaw(hvSysMap[id], v) }

func (b *hvfBackend) icacheInvalidate(ptr unsafe.Pointer, size uintptr) {
	if size > 0 {
		libcCall(darwinSys.icacheInval, uintptr(ptr), size, 0)
	}
}

func (b *hvfBackend) virtualTime() uint64 {
	now, _, _ := libcCall(darwinSys.machAbsTime, 0, 0, 0)
	return uint64(now) - b.vtimerOffset
}

// vtimerMask masks the vCPU's virtual timer, or lets it interrupt the guest.
func (b *hvfBackend) vtimerMask(masked bool) {
	var m uintptr
	if masked {
		m = 1
	}
	libcCall(b.vtimerMaskFn, uintptr(b.vcpu), m, 0)
}

func (b *hvfBackend) setDeadline(afterMicros uint64) {
	if afterMicros == 0 {
		b.deadline = 0
		b.setSysRaw(hvSysCNTVCTL, 0)
		b.vtimerMask(true)
		return
	}
	// ticks = afterMicros * 1000 * denom / numer (128-bit safe).
	hi, lo := bits.Mul64(afterMicros, 1000*uint64(b.timebase.denom))
	var ticks uint64
	if hi >= uint64(b.timebase.numer) {
		ticks = ^uint64(0) / 2
	} else {
		ticks, _ = bits.Div64(hi, lo, uint64(b.timebase.numer))
	}
	if ticks == 0 {
		ticks = 1
	}
	b.deadline = b.virtualTime() + ticks
	b.setSysRaw(hvSysCNTVCVAL, b.deadline)
	b.setSysRaw(hvSysCNTVCTL, 1)
	b.vtimerMask(false)
}

func (b *hvfBackend) deadlineExpired() bool {
	return b.deadline != 0 && int64(b.virtualTime()-b.deadline) >= 0
}

func (b *hvfBackend) run(guest bool) (vmExit, error) {
	if guest && b.deadline != 0 {
		if b.deadlineExpired() {
			return vmExit{kind: vmExitInterrupted}, nil
		}
		b.setSysRaw(hvSysCNTVCVAL, b.deadline)
		b.setSysRaw(hvSysCNTVCTL, 1)
		b.vtimerMask(false)
	} else if !guest && b.deadline != 0 {
		// Helper routines (SIMD load/save) must finish even if the guest quantum already expired.
		b.setSysRaw(hvSysCNTVCTL, 0)
		b.vtimerMask(true)
	}
	r, _, _ := blockingCall(b.runFn, uintptr(b.vcpu), 0, 0)
	if int32(r) != 0 {
		return vmExit{}, hvFormatErr(int32(r), "hv_vcpu_run")
	}
	switch b.exit.reason {
	case hvExitVTimer:
		b.vtimerMask(true)
		return vmExit{kind: vmExitInterrupted}, nil
	case hvExitCanceled:
		return vmExit{kind: vmExitInterrupted}, nil
	case hvExitException:
		syn := b.exit.syndrome
		switch (syn >> 26) & 0x3F {
		case 0x3C:
			return vmExit{kind: vmExitDebug, syndrome: syn}, nil
		case 0x01:
			return vmExit{kind: vmExitWFI, syndrome: syn}, nil
		case 0x18:
			return vmExit{kind: vmExitSysReg, syndrome: syn}, nil
		default:
			return vmExit{kind: vmExitOther, syndrome: syn, detail: b.exit.physicalAddr}, nil
		}
	default:
		return vmExit{kind: vmExitOther, detail: uint64(b.exit.reason)}, nil
	}
}

func (b *hvfBackend) kick() {
	vcpu := b.vcpu
	libcCall(b.vcpusExitFn, uintptr(unsafe.Pointer(&vcpu)), 1, 0)
}
