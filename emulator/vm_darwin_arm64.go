//go:build darwin && arm64

package emulator

import (
	"fmt"
	"math/bits"
	"sync"
	"syscall"
	"time"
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
	hvExitUnknown   = 3

	// hvUnknownRetries is how many exits of no reason (HV_EXIT_REASON_UNKNOWN) on end a vCPU
	// running EL0 code has entered again, waiting 1, 2, 4 ... ms before each, before the run
	// stops on one. The exit is the host's, not the guest's: no exception is taken and nothing
	// of the guest is changed, so the instruction it left at runs again, as it would on a real
	// machine that had not left it. They were seen under host memory pressure (the compressor
	// full and swapping, several machines at once), each gone at the first entry again.
	hvUnknownRetries = 8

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
	vmSysIDAA64ISAR0: 0xc030,
	vmSysIDAA64PFR0:  0xc020,
	vmSysIDAA64PFR1:  0xc021,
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

type hvfHost struct {
	getRegFn, setRegFn, getSysFn, setSysFn, runFn uintptr
	vcpusExitFn, vtimerMaskFn                     uintptr
	vmMap                                         func(addr unsafe.Pointer, ipa uint64, size uintptr, flags uint64) int32
	vmUnmap                                       func(ipa uint64, size uintptr) int32
	vcpuCreate                                    func(vcpu *uint64, exit **hvExit, config uintptr) int32
	trapDebug                                     func(vcpu uint64, enable bool) int32
	getVtimerOffset                               func(vcpu uint64, offset *uint64) int32
	setVtimerOffset                               func(vcpu uint64, offset uint64) int32

	// vtimerMu guards vtimerOffset, the first vCPU's virtual counter offset, which every later
	// one is given: EL0 reads CNTVCT_EL0 directly, and a thread moved to another vCPU must not
	// see it go back, as every core of a real machine reads the one system counter.
	vtimerMu     sync.Mutex
	vtimerKnown  bool
	vtimerOffset uint64

	ipaBitLen    int
	maxVCPUCount int
	timebase     hvTimebaseInfo
}

type hvfVCPU struct {
	host         *hvfHost
	vcpu         uint64
	exit         *hvExit
	vtimerOffset uint64
	deadline     uint64 // 0 when disarmed
	scratch      uint64
	unknowns     int // exits of no reason on end, entered again (see hvUnknownRetries)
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

// vmProfiled fails while the process has a profiling timer, as pprof.StartCPUProfile sets: until it is
// stopped, hv_vcpu_run neither enters the guest nor returns (macOS 27.3, also in a C program that does
// nothing else, and with SIGPROF blocked).
func vmProfiled() error {
	const itimerProf = 2
	var timer struct{ interval, value syscall.Timeval }
	if _, _, errno := syscall.Syscall(syscall.SYS_GETITIMER, itimerProf, uintptr(unsafe.Pointer(&timer)), 0); errno != 0 {
		return fmt.Errorf("getitimer: %w", errno)
	}
	if timer.interval != (syscall.Timeval{}) || timer.value != (syscall.Timeval{}) {
		return errProfiled
	}
	return nil
}

func newVMHost() (vmHost, error) {
	initDarwinSys()
	lib, err := purego.Dlopen("/System/Library/Frameworks/Hypervisor.framework/Hypervisor", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, fmt.Errorf("load Hypervisor.framework: %w", err)
	}
	h := &hvfHost{}
	var vmCreate func(config uintptr) int32
	for name, to := range map[string]any{
		"hv_vcpu_get_reg":                   &h.getRegFn,
		"hv_vcpu_set_reg":                   &h.setRegFn,
		"hv_vcpu_get_sys_reg":               &h.getSysFn,
		"hv_vcpu_set_sys_reg":               &h.setSysFn,
		"hv_vcpu_run":                       &h.runFn,
		"hv_vcpus_exit":                     &h.vcpusExitFn,
		"hv_vcpu_set_vtimer_mask":           &h.vtimerMaskFn,
		"hv_vm_create":                      &vmCreate,
		"hv_vm_map":                         &h.vmMap,
		"hv_vm_unmap":                       &h.vmUnmap,
		"hv_vcpu_create":                    &h.vcpuCreate,
		"hv_vcpu_set_trap_debug_exceptions": &h.trapDebug,
		"hv_vcpu_get_vtimer_offset":         &h.getVtimerOffset,
		"hv_vcpu_set_vtimer_offset":         &h.setVtimerOffset,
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

	maxVCPUs := vmMaxVCPUs
	if maxAddr, err := purego.Dlsym(lib, "hv_vm_get_max_vcpu_count"); err == nil {
		var getMaxVCPUs func(*uint32) int32
		purego.RegisterFunc(&getMaxVCPUs, maxAddr)
		var count uint32
		if getMaxVCPUs(&count) == 0 && count > 0 {
			maxVCPUs = min(int(count), vmMaxVCPUs)
		}
	}

	darwinSys.machTimebase(&h.timebase)
	if h.timebase.numer == 0 || h.timebase.denom == 0 {
		h.timebase = hvTimebaseInfo{numer: 125, denom: 3}
	}
	h.ipaBitLen = ipaBits
	h.maxVCPUCount = maxVCPUs
	return h, nil
}

func (h *hvfHost) ipaBits() int        { return h.ipaBitLen }
func (h *hvfHost) maxMemslots() uint32 { return 1 << 20 } // HVF has no small fixed memslot table
func (h *hvfHost) maxVCPUs() int       { return h.maxVCPUCount }

func (h *hvfHost) mapRegion(_ uint32, ipa uint64, host unsafe.Pointer, size uint64) error {
	if r := h.vmMap(host, ipa, uintptr(size), 7); r != 0 {
		return hvFormatErr(r, fmt.Sprintf("hv_vm_map %#x+%#x", ipa, size))
	}
	return nil
}

func (h *hvfHost) unmapRegion(_ uint32, ipa uint64, size uint64) error {
	if r := h.vmUnmap(ipa, uintptr(size)); r != 0 {
		return hvFormatErr(r, fmt.Sprintf("hv_vm_unmap %#x+%#x", ipa, size))
	}
	return nil
}

func (h *hvfHost) icacheInvalidate(ptr unsafe.Pointer, size uintptr) {
	if size > 0 {
		libcCall(darwinSys.icacheInval, uintptr(ptr), size, 0)
	}
}

func (h *hvfHost) newVCPU(_ int) (vmVCPUBackend, error) {
	v := &hvfVCPU{host: h}
	if r := h.vcpuCreate(&v.vcpu, &v.exit, 0); r != 0 {
		return nil, hvFormatErr(r, "hv_vcpu_create")
	}
	if r := h.trapDebug(v.vcpu, true); r != 0 {
		return nil, hvFormatErr(r, "hv_vcpu_set_trap_debug_exceptions")
	}
	h.vtimerMu.Lock()
	if !h.vtimerKnown {
		if r := h.getVtimerOffset(v.vcpu, &v.vtimerOffset); r != 0 {
			h.vtimerMu.Unlock()
			return nil, hvFormatErr(r, "hv_vcpu_get_vtimer_offset")
		}
		h.vtimerKnown, h.vtimerOffset = true, v.vtimerOffset
	} else {
		v.vtimerOffset = h.vtimerOffset
		if r := h.setVtimerOffset(v.vcpu, v.vtimerOffset); r != 0 {
			h.vtimerMu.Unlock()
			return nil, hvFormatErr(r, "hv_vcpu_set_vtimer_offset")
		}
	}
	h.vtimerMu.Unlock()
	v.vtimerMask(true)
	return v, nil
}

func (v *hvfVCPU) getReg(id vmReg) uint64 {
	r, _, _ := libcCall(v.host.getRegFn, uintptr(v.vcpu), uintptr(id), uintptr(unsafe.Pointer(&v.scratch)))
	hvMust(r, "get_reg")
	return v.scratch
}

func (v *hvfVCPU) setReg(id vmReg, val uint64) {
	r, _, _ := libcCall(v.host.setRegFn, uintptr(v.vcpu), uintptr(id), uintptr(val))
	hvMust(r, "set_reg")
}

func (v *hvfVCPU) getSysRaw(raw uint32) uint64 {
	r, _, _ := libcCall(v.host.getSysFn, uintptr(v.vcpu), uintptr(raw), uintptr(unsafe.Pointer(&v.scratch)))
	hvMust(r, "get_sys_reg")
	return v.scratch
}

func (v *hvfVCPU) setSysRaw(raw uint32, val uint64) {
	r, _, _ := libcCall(v.host.setSysFn, uintptr(v.vcpu), uintptr(raw), uintptr(val))
	hvMust(r, "set_sys_reg")
}

func (v *hvfVCPU) getSys(id vmSysReg) uint64      { return v.getSysRaw(hvSysMap[id]) }
func (v *hvfVCPU) setSys(id vmSysReg, val uint64) { v.setSysRaw(hvSysMap[id], val) }

func (v *hvfVCPU) virtualTime() uint64 {
	now, _, _ := libcCall(darwinSys.machAbsTime, 0, 0, 0)
	return uint64(now) - v.vtimerOffset
}

// vtimerMask masks the vCPU's virtual timer, or lets it interrupt the guest.
func (v *hvfVCPU) vtimerMask(masked bool) {
	var m uintptr
	if masked {
		m = 1
	}
	libcCall(v.host.vtimerMaskFn, uintptr(v.vcpu), m, 0)
}

func (v *hvfVCPU) setDeadline(afterMicros uint64) {
	if afterMicros == 0 {
		v.deadline = 0
		v.setSysRaw(hvSysCNTVCTL, 0)
		v.vtimerMask(true)
		return
	}
	// ticks = afterMicros * 1000 * denom / numer (128-bit safe).
	hi, lo := bits.Mul64(afterMicros, 1000*uint64(v.host.timebase.denom))
	var ticks uint64
	if hi >= uint64(v.host.timebase.numer) {
		ticks = ^uint64(0) / 2
	} else {
		ticks, _ = bits.Div64(hi, lo, uint64(v.host.timebase.numer))
	}
	if ticks == 0 {
		ticks = 1
	}
	v.deadline = v.virtualTime() + ticks
	v.setSysRaw(hvSysCNTVCVAL, v.deadline)
	v.setSysRaw(hvSysCNTVCTL, 1)
	v.vtimerMask(false)
}

func (v *hvfVCPU) deadlineExpired() bool {
	return v.deadline != 0 && int64(v.virtualTime()-v.deadline) >= 0
}

func (v *hvfVCPU) run(guest bool) (vmExit, error) {
	if guest && v.deadline != 0 {
		if v.deadlineExpired() {
			return vmExit{kind: vmExitInterrupted}, nil
		}
		v.setSysRaw(hvSysCNTVCVAL, v.deadline)
		v.setSysRaw(hvSysCNTVCTL, 1)
		v.vtimerMask(false)
	} else if !guest && v.deadline != 0 {
		// Helper routines (SIMD load/save) must finish even if the guest quantum already expired.
		v.setSysRaw(hvSysCNTVCTL, 0)
		v.vtimerMask(true)
	}
	r, _, _ := blockingCall(v.host.runFn, uintptr(v.vcpu), 0, 0)
	if int32(r) != 0 {
		return vmExit{}, hvFormatErr(int32(r), "hv_vcpu_run")
	}
	if v.exit.reason != hvExitUnknown {
		v.unknowns = 0
	} else if guest && v.unknowns < hvUnknownRetries && v.getReg(vmRegCPSR)&0xF == 0 {
		v.unknowns++
		vm.unknownExits.Add(1)
		time.Sleep(time.Millisecond << (v.unknowns - 1))
		return vmExit{kind: vmExitInterrupted}, nil // entered again where it left EL0
	}
	switch v.exit.reason {
	case hvExitVTimer:
		v.vtimerMask(true)
		return vmExit{kind: vmExitInterrupted}, nil
	case hvExitCanceled:
		return vmExit{kind: vmExitInterrupted}, nil
	case hvExitException:
		syn := v.exit.syndrome
		switch (syn >> 26) & 0x3F {
		case 0x3C:
			return vmExit{kind: vmExitDebug, syndrome: syn}, nil
		case 0x01:
			return vmExit{kind: vmExitWFI, syndrome: syn}, nil
		case 0x18:
			return vmExit{kind: vmExitSysReg, syndrome: syn}, nil
		default:
			return vmExit{kind: vmExitOther, syndrome: syn, detail: v.exit.physicalAddr}, nil
		}
	default:
		return vmExit{kind: vmExitOther, detail: uint64(v.exit.reason)}, nil
	}
}

func (v *hvfVCPU) kick() {
	vcpu := v.vcpu
	libcCall(v.host.vcpusExitFn, uintptr(unsafe.Pointer(&vcpu)), 1, 0)
}
