//go:build (darwin && arm64) || (linux && arm64)

package emulator

// Shared ARM64 hardware-virtualization engine backed by either Apple's Hypervisor.framework
// (macOS arm64) or Linux /dev/kvm (Linux arm64).
//
// Guest code runs natively at EL0 of a single process-wide VM with one or more vCPUs, each bound
// to a dedicated pinned OS thread. Stage-1 page tables use the 16 KiB granule on Hypervisor.framework
// (every Apple core has it), a 16 KiB Darwin guest page to one L3 entry in three levels of tables,
// and the 4 KiB granule on KVM (some arm64 Linux hosts have only 4 KiB and 64 KiB), a guest page
// to four contiguous L3 entries in four levels; with 8-bit ASIDs in TTBR0_EL1. A TLB entry of 4 KiB
// covers a quarter of what one of 16 KiB does, and guest code walking much memory missed it the
// more. TTBR1_EL1 maps EL1 kernel memory at the top of virtual memory, in 4 KiB parts of 16 KiB
// frames: the exception vector table (filled with BRK traps), a helper-routine part (TLBI/IC
// flush + eret, and SIMD Q0..Q31 load/save), and 32 KiB of per-vCPU SIMD staging buffers (512
// bytes per vCPU, supporting up to 64 vCPUs).

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	vmPageSize = pageSize // 16 KiB Darwin guest page
	vmPartSize = 0x1000   // a 4 KiB part of an EL1 frame (code, vectors, SIMD staging)

	vmRAMBase         uint64 = 0x1_0000_0000 // 4 GiB IPA base for private RAM + page tables
	vmMaxRAMSize      uint64 = 32 << 30      // cap private RAM arena at 32 GiB
	vmSharedChunkSize uint64 = 16 << 20      // 16 MiB shared host mapping granularity

	vmMaxVCPUs     = 64
	vmSIMDSlotSize = 512 // 32 * 16 bytes (Q0..Q31)

	// TTBR1_EL1 kernel virtual addresses, in the 16 KiB frame at 0x...C000 (code and vectors,
	// EL1 RO+X) and the two at 0x...4000 (SIMD staging, EL1 RW+XN):
	//   vmKernelCode: helper stubs (part 3 of its frame)
	//   vmVectors:    exception vectors (part 1, 2 KiB aligned)
	//   vmKernelData: 8 x 4 KiB SIMD staging (64 x 512 B slots)
	vmKernelCode      uint64 = 0xFFFF_FFFF_FFFF_F000
	vmVectors         uint64 = 0xFFFF_FFFF_FFFF_D000
	vmKernelData      uint64 = 0xFFFF_FFFF_FFFF_4000
	vmKernelDataPages        = 8

	// Offsets inside vmKernelCode.
	vmStubFlush  = 0x000
	vmStubFlushI = 0x040
	vmStubLoad   = 0x080
	vmStubSave   = 0x100
	vmStubICache = 0x180

	// Reserved BRK immediates used by EL1 vectors, EL1 helper stubs, and temporary until traps.
	vmTrapVector = 0x7ffe
	vmTrapStub   = 0x7ffd
	vmTrapUntil  = 0x7ffc

	vmEL1h = 0x3c5

	// Quantum used by startFor (1 ms, matching cputimers.go's look interval).
	vmQuantumMicros = 1000

	// Register cache slots per thread context: x0..x30, then these.
	slotSP, slotTPIDR, slotFPCR, slotFPSR, slotTPIDRRO = 31, 32, 33, 34, 35
	slotCount                                          = 36
	slotsAll                                           = 1<<slotCount - 1
	slotsHost                                          = 1 << slotTPIDRRO // only changed by host
)

// vmReg identifies a core register on vmVCPUBackend.
type vmReg uint32

const (
	vmRegX0   vmReg = 0 // 0..30 = x0..x30
	vmRegPC   vmReg = 31
	vmRegFPCR vmReg = 32
	vmRegFPSR vmReg = 33
	vmRegCPSR vmReg = 34
)

// vmSysReg identifies an architectural system register on vmVCPUBackend.
type vmSysReg uint32

const (
	vmSysSPEL0 vmSysReg = iota
	vmSysTPIDR
	vmSysTPIDRRO
	vmSysELR
	vmSysSPSR
	vmSysESR
	vmSysFAR
	vmSysVBAR
	vmSysTTBR0
	vmSysTTBR1
	vmSysTCR
	vmSysMAIR
	vmSysSCTLR
	vmSysCPACR
	vmSysIDAA64MMFR0
	vmSysCNTKCTL
	vmSysIDAA64ISAR0
	vmSysIDAA64PFR0
	vmSysIDAA64PFR1
)

type vmExitKind uint8

const (
	vmExitInterrupted vmExitKind = iota
	vmExitDebug                  // BRK trap (EC=0x3C)
	vmExitWFI                    // WFI/WFE trap (EC=0x01)
	vmExitSysReg                 // trapped MSR/MRS/System instruction (EC=0x18)
	vmExitOther
)

type vmExit struct {
	kind     vmExitKind
	syndrome uint64
	detail   uint64
}

// vmHost is the process-wide VM layer (Hypervisor.framework or KVM).
type vmHost interface {
	ipaBits() int
	maxMemslots() uint32
	maxVCPUs() int
	mapRegion(slot uint32, ipa uint64, host unsafe.Pointer, size uint64) error
	unmapRegion(slot uint32, ipa uint64, size uint64) error
	icacheInvalidate(ptr unsafe.Pointer, size uintptr)
	newVCPU(index int) (vmVCPUBackend, error) // called on the new vCPU's pinned OS thread
}

// vmVCPUBackend is a single hardware vCPU bound to its creator OS thread.
// Every method except kick is called on that vCPU's pinned OS thread.
type vmVCPUBackend interface {
	getReg(id vmReg) uint64
	setReg(id vmReg, v uint64)
	getSys(id vmSysReg) uint64
	setSys(id vmSysReg, v uint64)
	setDeadline(afterMicros uint64) // 0 disarms
	deadlineExpired() bool
	run(guest bool) (vmExit, error)
	kick() // safe from any goroutine
}

// vmSharedChunk tracks a host-backed shared memory chunk mapped into the VM's IPA space.
type vmSharedChunk struct {
	host uintptr
	ipa  uint64
	size uint64
	slot uint32
	refs int
}

// vmVCPU owns one hardware vCPU and its dedicated pinned OS thread.
type vmVCPU struct {
	index int
	be    vmVCPUBackend
	work  chan vmWork
	tid   atomic.Uint64

	simdVA   uint64
	simdData []byte

	// State accessed only on this vCPU's own OS thread:
	loadedSpaceID  uint64
	loadedCtx      *vmContext
	asidOwner      [256]uint64
	seenTLBGen     map[uint64]uint64
	seenICacheGen  map[uint64]uint64
	needFlush      bool
	needICache     bool
	deadlineMicros uint64

	// Concurrency / shootdown / kick coordination:
	leased      bool                     // somebody's to use (see vmLease; under vm.leaseMu)
	inWorker    atomic.Bool              // true while executing inside multi-core vcpuWorker (not servicing c.work)
	inGuest     atomic.Bool              // true while entering/inside/exiting be.run(true)
	kicked      atomic.Bool              // set by kick() to guard HVF's pre-entry window
	wantSync    atomic.Bool              // set before kick() to force full register sync before leaving guest
	activeSpace atomic.Pointer[vmEngine] // address space currently executing in EL0
}

func (c *vmVCPU) do(fn func()) {
	if currentThreadID() == c.tid.Load() {
		fn()
		return
	}
	doOn(c.work, fn)
}

func (c *vmVCPU) startAsync(fn func()) chan any {
	done := make(chan any, 1)
	c.work <- vmWork{fn: fn, done: done}
	return done
}

func (c *vmVCPU) kick() {
	c.kicked.Store(true)
	c.be.kick()
}

func (c *vmVCPU) markEnterGuest(space *vmEngine) {
	c.kicked.Store(false)
	c.wantSync.Store(false)
	c.activeSpace.Store(space)
	c.inGuest.Store(true)
}

func (c *vmVCPU) markLeaveGuest() {
	c.activeSpace.Store(nil)
	c.inGuest.Store(false)
}

// waitOutOfGuest kicks c and waits until it has exited EL0 (for space, or any space if nil).
func (c *vmVCPU) waitOutOfGuest(space *vmEngine, syncRegs bool) {
	for spins := 0; c.inGuest.Load() && (space == nil || c.activeSpace.Load() == space); spins++ {
		if syncRegs {
			c.wantSync.Store(true)
		}
		c.kick()
		if spins < 20 {
			runtime.Gosched()
		} else {
			time.Sleep(50 * time.Microsecond)
		}
	}
}

func (c *vmVCPU) configureEL1(tcr, kernelRoot uint64) {
	c.be.setSys(vmSysVBAR, vmVectors)
	c.be.setSys(vmSysTTBR1, kernelRoot)
	c.be.setSys(vmSysMAIR, 0xFF)
	c.be.setSys(vmSysTCR, tcr)
	// M|C|I|DZE|UCT|UCI|EOS|EIS|SPAN (unaligned OK, WXN=0, pointer-auth keys off).
	c.be.setSys(vmSysSCTLR, 0xC50838|1|1<<2|1<<12|1<<14|1<<15|1<<26)
	c.be.setSys(vmSysCPACR, 3<<20)
	// EL0VCTEN (matching XNU CNTKCTL_EL1_PL0VCTEN): allow EL0 reads of CNTVCT_EL0 and CNTFRQ_EL0.
	// Leave EL0PCTEN=0 (Hypervisor.framework traps CNTPCT_EL0 at EL2) and EL0VTEN/EL0PTEN=0.
	c.be.setSys(vmSysCNTKCTL, 1<<1)
}

var vm struct {
	once    sync.Once
	initErr error
	host    vmHost

	vcpuMu    sync.Mutex
	vcpus     [vmMaxVCPUs]*vmVCPU
	vcpuCount atomic.Int32
	leaseMu   sync.Mutex
	leaseCond sync.Cond // a virtual CPU was given back; its L is leaseMu

	memMu   sync.Mutex
	ram     []byte
	ramSize uint64
	next    uint64   // 16 KiB pages handed out from ram so far
	free    []uint64 // returned 16 KiB page IPAs
	// frames counts who points at each frame that several may point at (see vmNewFrame): what
	// none of them may write, freed when the last lets go.
	frames map[uint64]int32

	asids     *asidAllocator
	sharedIPA *ipaAllocator
	slots     *memslotAllocator
	shared    map[uintptr]*vmSharedChunk

	tcr        uint64
	kernelRoot uint64
	gran       uint64                    // Stage-1 translation granule: 4 or 16 KiB (stage1Config)
	dataPages  [vmKernelDataPages]uint64 // IPA of each 4 KiB SIMD staging part
	hostPage   uint64
	idRegs     map[[2]uint32]uint64 // the vCPUs' ID registers (op0 3, op1 0, CRn 0) by CRm and op2

	exits, traps, switches, flushes atomic.Uint64
	icacheFlushes                   atomic.Uint64 // entries that made the instruction cache new and kept the translations
	unknownExits                    atomic.Uint64 // exits the hypervisor gave no reason for, entered again (hvUnknownRetries)
}

func vmCurrentVCPU() *vmVCPU {
	n := int(vm.vcpuCount.Load())
	if n == 0 {
		return nil
	}
	tid := currentThreadID()
	for i := range n {
		if vm.vcpus[i].tid.Load() == tid {
			return vm.vcpus[i]
		}
	}
	return nil
}

// vmDo does something short on a virtual CPU's thread: the caller's, or that of one nobody uses.
// A thread that is no virtual CPU's may be the multi-core coordinator, as it brings the kexts an
// interrupt of the host's: those that run guests would never take its work.
func vmDo(fn func()) {
	if err := vmDoOn(context.Background(), 0, fn); err != nil {
		stopf("%v", err)
	}
}

// vmDoRun is vmDo for a machine's whole run, which leaves one virtual CPU for what is short, and
// waits for its own until ctx is done.
func vmDoRun(ctx context.Context, fn func()) error { return vmDoOn(ctx, 1, fn) }

func vmDoOn(ctx context.Context, leave int, fn func()) error {
	if vmCurrentVCPU() != nil {
		fn()
		return nil
	}
	cs, err := vmLease(ctx, 1, leave)
	if err != nil {
		return err
	}
	defer vmGiveBack(cs)
	c := cs[0]
	c.do(func() {
		defer c.detachLoaded() // the next to use what it has loaded may do so on another
		fn()
	})
	return nil
}

// vmLease takes n virtual CPUs that nobody uses, making them if need be, for the caller to give
// back (vmGiveBack). The process has one VM, whose virtual CPUs its machines share: each run has
// its own of them, and waits for one when they are all at work, until ctx is done. Of all the host allows, leave are
// left alone, unless there are too few.
func vmLease(ctx context.Context, n, leave int) ([]*vmVCPU, error) {
	if err := vmSetup(); err != nil {
		return nil, err
	}
	most := vm.host.maxVCPUs()
	if n > most {
		return nil, fmt.Errorf("requested %d CPUs, exceeding host hypervisor limit of %d", n, most)
	}
	most = max(n, most-leave)
	defer context.AfterFunc(ctx, func() {
		vm.leaseMu.Lock() // who looked at ctx before it was done waits by now
		defer vm.leaseMu.Unlock()
		vm.leaseCond.Broadcast()
	})()
	vm.leaseMu.Lock()
	defer vm.leaseMu.Unlock()
	for {
		made := int(vm.vcpuCount.Load())
		var free []*vmVCPU
		for _, c := range vm.vcpus[:made] {
			if !c.leased {
				free = append(free, c)
			}
		}
		if want := made - len(free) + n; want <= most {
			if want > made {
				all, err := vmEnsureVCPUs(want)
				if err != nil {
					return nil, err
				}
				free = append(free, all[made:]...)
			}
			for _, c := range free[:n] {
				c.leased = true
			}
			return free[:n], nil
		}
		if ctx.Err() != nil {
			return nil, canceled(ctx, nil)
		}
		vm.leaseCond.Wait()
	}
}

func vmGiveBack(cs []*vmVCPU) {
	vm.leaseMu.Lock()
	for _, c := range cs {
		c.leased = false
	}
	vm.leaseMu.Unlock()
	vm.leaseCond.Broadcast()
}

// vmMaxHostVCPUs is how many CPUs a machine may have: of the virtual CPUs the host allows, one is
// for what the machine's coordinator has to run on one while the others are its guests' (vmDo).
func vmMaxHostVCPUs() int {
	if err := vmSetup(); err != nil {
		return 1
	}
	return max(1, vm.host.maxVCPUs()-1)
}

func vmSpawnVCPU(index int) (*vmVCPU, error) {
	pageIdx := index / (vmPartSize / vmSIMDSlotSize)
	offInPage := (index % (vmPartSize / vmSIMDSlotSize)) * vmSIMDSlotSize
	c := &vmVCPU{
		index:         index,
		work:          make(chan vmWork),
		simdVA:        vmKernelData + uint64(index)*vmSIMDSlotSize,
		seenTLBGen:    map[uint64]uint64{},
		seenICacheGen: map[uint64]uint64{},
	}
	if vm.ram != nil {
		c.simdData = vmPartAt(vm.dataPages[pageIdx])[offInPage : offInPage+vmSIMDSlotSize]
	}
	initCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		tid := currentThreadID()
		c.tid.Store(tid)
		be, err := vm.host.newVCPU(index)
		if err != nil {
			initCh <- err
			return
		}
		c.be = be
		if vm.kernelRoot != 0 {
			c.configureEL1(vm.tcr, vm.kernelRoot)
		}
		initCh <- nil
		for w := range c.work {
			w.run()
		}
	}()
	if err := <-initCh; err != nil {
		return nil, err
	}
	return c, nil
}

// vmEnsureVCPUs ensures at least n hardware vCPUs exist and returns vm.vcpus[:n].
func vmEnsureVCPUs(n int) ([]*vmVCPU, error) {
	if err := vmSetup(); err != nil {
		return nil, err
	}
	if n < 1 {
		n = 1
	}
	maxN := vm.host.maxVCPUs()
	if n > maxN {
		return nil, fmt.Errorf("requested %d CPUs, exceeding host hypervisor limit of %d", n, maxN)
	}
	if int(vm.vcpuCount.Load()) >= n {
		return vm.vcpus[:n], nil
	}
	vm.vcpuMu.Lock()
	defer vm.vcpuMu.Unlock()
	for cur := int(vm.vcpuCount.Load()); cur < n; cur++ {
		c, err := vmSpawnVCPU(cur)
		if err != nil {
			return nil, err
		}
		vm.vcpus[cur] = c
		vm.vcpuCount.Store(int32(cur + 1))
	}
	return vm.vcpus[:n], nil
}

// vmQuiesceSpace kicks every vCPU other than self currently executing EL0 in space and waits
// until they have exited EL0 (and synced their registers if syncRegs is true).
func vmQuiesceSpace(space *vmEngine, self *vmVCPU, syncRegs bool) {
	n := int(vm.vcpuCount.Load())
	if n <= 1 {
		return
	}
	for {
		var pending []*vmVCPU
		for i := range n {
			c := vm.vcpus[i]
			if c == nil || c == self {
				continue
			}
			if c.inGuest.Load() && (space == nil || c.activeSpace.Load() == space) {
				if syncRegs {
					c.wantSync.Store(true)
				}
				c.kick()
				pending = append(pending, c)
			}
		}
		if len(pending) == 0 {
			return
		}
		for _, c := range pending {
			c.waitOutOfGuest(space, syncRegs)
		}
	}
}

func vmSetup() error {
	vm.once.Do(func() {
		vm.leaseCond.L = &vm.leaseMu
		host, err := newVMHost()
		if err != nil {
			vm.initErr = err
			return
		}
		vm.host = host
		c0, err := vmSpawnVCPU(0)
		if err != nil {
			vm.initErr = err
			return
		}
		vm.vcpus[0] = c0
		vm.vcpuCount.Store(1)
		c0.do(func() { vm.initErr = vmInitOnPrimary(c0) })
	})
	return vm.initErr
}

func vmInitOnPrimary(c0 *vmVCPU) error {
	vm.hostPage = uint64(os.Getpagesize())

	mmfr0 := c0.be.getSys(vmSysIDAA64MMFR0)
	vm.idRegs = map[[2]uint32]uint64{{7, 0}: mmfr0, {6, 0}: c0.be.getSys(vmSysIDAA64ISAR0), {4, 0}: c0.be.getSys(vmSysIDAA64PFR0), {4, 1}: c0.be.getSys(vmSysIDAA64PFR1)}
	tcr, ipaLimit, gran16, ok := stage1Config(vm.host.ipaBits(), mmfr0, vmRAMBase, runtime.GOOS == "darwin")
	if !ok {
		return fmt.Errorf("virtualization: 4 KiB Stage-1 granule or %d-bit IPA space is unsupported", vm.host.ipaBits())
	}
	vm.gran = 0x1000
	if gran16 {
		vm.gran = 0x4000
	}

	avail := ipaLimit - vmRAMBase
	ramSize := min(vmMaxRAMSize, avail/2) &^ (16<<20 - 1)
	if ramSize < 64<<20 {
		return fmt.Errorf("virtualization: insufficient IPA space (%#x bytes available)", avail)
	}
	ram, err := syscall.Mmap(-1, 0, int(ramSize), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE|syscall.MAP_NORESERVE)
	if err != nil {
		return fmt.Errorf("virtualization: reserve guest RAM: %w", err)
	}
	if err := vm.host.mapRegion(0, vmRAMBase, unsafe.Pointer(&ram[0]), ramSize); err != nil {
		_ = syscall.Munmap(ram)
		return fmt.Errorf("virtualization: map guest RAM: %w", err)
	}

	vm.ram = ram
	vm.ramSize = ramSize
	vm.tcr = tcr
	vm.asids = newASIDAllocator()
	sharedAlign := max(uint64(vmPageSize), vm.hostPage)
	sharedBase := align(vmRAMBase+ramSize, sharedAlign)
	vm.sharedIPA = newIPAAllocator(sharedBase, ipaLimit&^(sharedAlign-1), sharedAlign)
	vm.slots = newMemslotAllocator(1, vm.host.maxMemslots())
	vm.shared = map[uintptr]*vmSharedChunk{}

	// Kernel TTBR1_EL1 address space: three 16 KiB frames of 4 KiB parts,
	//   pgChunk:    [1] vectors (vmVectors), [3] code (vmKernelCode)
	//   dataChunk0: [0..3] SIMD staging parts 0..3 (vmKernelData)
	//   dataChunk1: [0..3] SIMD staging parts 4..7
	// and the tables that map them (below).
	pgChunk := vmAllocPageLocked()
	dataChunk0 := vmAllocPageLocked()
	dataChunk1 := vmAllocPageLocked()
	code, vectors := pgChunk+3*vmPartSize, pgChunk+vmPartSize

	for i := range 4 {
		vm.dataPages[i] = dataChunk0 + uint64(i)*vmPartSize
		vm.dataPages[4+i] = dataChunk1 + uint64(i)*vmPartSize
	}

	codeWords := make([]uint32, vmPartSize/4)
	put := func(at int, w ...uint32) { copy(codeWords[at/4:], w) }
	// Flush TLB across Inner Shareable domain (vCPU thread can migrate across host cores).
	put(vmStubFlush, 0xD508831F, 0xD5033F9F, 0xD5033FDF, 0xD69F03E0)              // tlbi vmalle1is; dsb sy; isb; eret
	put(vmStubFlushI, 0xD508831F, 0xD508711F, 0xD5033F9F, 0xD5033FDF, 0xD69F03E0) // tlbi vmalle1is; ic ialluis; dsb sy; isb; eret
	// Code written, or mapped where nothing was, needs the instruction cache made new and no
	// translation forgotten: every change of a translation bumps tlbGen besides.
	put(vmStubICache, 0xD508711F, 0xD5033F9F, 0xD5033FDF, 0xD69F03E0) // ic ialluis; dsb sy; isb; eret
	for i := range uint32(16) {
		pair := i<<16 | (2*i+1)<<10 | 2*i // [x0, #32*i], q(2i), q(2i+1)
		put(vmStubLoad+4*int(i), 0xAD400000|pair)
		put(vmStubSave+4*int(i), 0xAD000000|pair)
	}
	put(vmStubLoad+64, arm64BRK(vmTrapStub))
	put(vmStubSave+64, arm64BRK(vmTrapStub))
	codeSlice := vmPartAt(code)
	copy(codeSlice, le32(codeWords...))
	vm.host.icacheInvalidate(unsafe.Pointer(&codeSlice[0]), vmPartSize)

	vecWords := make([]uint32, 0x800/4)
	vecTrap := arm64BRK(vmTrapVector)
	for i := range vecWords {
		vecWords[i] = vecTrap
	}
	vecSlice := vmPartAt(vectors)
	copy(vecSlice, le32(vecWords...))
	vm.host.icacheInvalidate(unsafe.Pointer(&vecSlice[0]), vmPartSize)

	// Global EL1 descriptors (nG=0): AF=1<<10, SH=3<<8, AttrIndx=0, valid page=3.
	const (
		el1ROX  = 3 | 1<<7 | 3<<8 | 1<<10 | 1<<54  // AP=10 (EL1 RO), UXN=1, PXN=0
		el1RWXN = 3 | 3<<8 | 1<<10 | 1<<53 | 1<<54 // AP=00 (EL1 RW), PXN=1, UXN=1
	)
	put64 := func(table uint64, idx int, desc uint64) { le.PutUint64(vmTableAt(table)[idx*8:], desc) }
	if gran16 {
		// L1[2047] -> L2[2047] -> L3[2045..2047], a 16 KiB frame each.
		l1, l2, l3 := vmAllocPageLocked(), vmAllocPageLocked(), vmAllocPageLocked()
		put64(l1, 2047, l2|3)
		put64(l2, 2047, l3|3)
		put64(l3, 2047, pgChunk|el1ROX)
		put64(l3, 2045, dataChunk0|el1RWXN)
		put64(l3, 2046, dataChunk1|el1RWXN)
		vm.kernelRoot = l1
	} else {
		// L0[511] -> L1[511] -> L2[511] -> L3[500..511], four 4 KiB tables in one frame.
		tblChunk := vmAllocPageLocked()
		l0, l1, l2, l3 := tblChunk, tblChunk+vm.gran, tblChunk+2*vm.gran, tblChunk+3*vm.gran
		put64(l0, 511, l1|3)
		put64(l1, 511, l2|3)
		put64(l2, 511, l3|3)
		put64(l3, 511, code|el1ROX)
		put64(l3, 509, vectors|el1ROX)
		for i := range vmKernelDataPages {
			put64(l3, 500+i, vm.dataPages[i]|el1RWXN)
		}
		vm.kernelRoot = l0
	}
	c0.simdData = vmPartAt(vm.dataPages[0])[:vmSIMDSlotSize]
	c0.configureEL1(tcr, vm.kernelRoot)
	return nil
}

func vmPageAt(ipa uint64) []byte  { return vm.ram[ipa-vmRAMBase : ipa-vmRAMBase+vmPageSize] }
func vmTableAt(ipa uint64) []byte { return vm.ram[ipa-vmRAMBase : ipa-vmRAMBase+vm.gran] }
func vmPartAt(ipa uint64) []byte  { return vm.ram[ipa-vmRAMBase : ipa-vmRAMBase+vmPartSize] }

// vmAllocPageLocked allocates a zeroed 16 KiB guest page frame from the main RAM arena (caller holds vm.memMu).
func vmAllocPageLocked() uint64 {
	if n := len(vm.free); n > 0 {
		ipa := vm.free[n-1]
		vm.free = vm.free[:n-1]
		return ipa
	}
	if (vm.next+1)*vmPageSize > vm.ramSize {
		stopf("virtualization: the machine's %d GB of RAM are used up", vm.ramSize>>30)
	}
	ipa := vmRAMBase + vm.next*vmPageSize
	vm.next++
	return ipa
}

func vmAllocPage() uint64 {
	vm.memMu.Lock()
	defer vm.memMu.Unlock()
	return vmAllocPageLocked()
}

func vmReleasePageLocked(ipa uint64) {
	clear(vmPageAt(ipa))
	vm.free = append(vm.free, ipa)
}

// vmNewFrame is a frame holding data (zeros past it), which address spaces may point at
// together for as long as none of them writes it (memMapFrames), and its one reference, the
// caller's, which vmReleaseFrame gives back. Many processes have the same pages of the shared
// cache's code and read-only data: each pointing at its own copy is most of a machine's memory.
// The frame's code is made visible to instruction fetch, as a page that may be run must be.
func vmNewFrame(data []byte) uint64 {
	ipa := vmAllocPage()
	mem := vmPageAt(ipa)
	copy(mem, data)
	vm.host.icacheInvalidate(unsafe.Pointer(&mem[0]), vmPageSize)
	vm.memMu.Lock()
	if vm.frames == nil {
		vm.frames = map[uint64]int32{}
	}
	vm.frames[ipa] = 1
	vm.memMu.Unlock()
	return ipa
}

func vmReleaseFrame(ipa uint64) {
	vm.memMu.Lock()
	defer vm.memMu.Unlock()
	vmReleaseFrameLocked(ipa)
}

func vmReleaseFrameLocked(ipa uint64) {
	switch n := vm.frames[ipa]; {
	case n <= 0:
		stopf("virtualization: frame %#x let go of more often than taken", ipa)
	case n == 1:
		delete(vm.frames, ipa)
		vmReleasePageLocked(ipa)
	default:
		vm.frames[ipa] = n - 1
	}
}

// releasePageLocked gives back what a page points at (caller holds vm.memMu).
func (e *vmEngine) releasePageLocked(pg *vmPage) {
	switch {
	case pg.shared != nil:
		e.releaseSharedPageLocked(pg)
	case pg.common:
		vmReleaseFrameLocked(pg.ipa)
	default:
		vmReleasePageLocked(pg.ipa)
	}
}

func (c *vmVCPU) getSlot(slot int) uint64 {
	switch slot {
	case slotSP:
		return c.be.getSys(vmSysSPEL0)
	case slotTPIDR:
		return c.be.getSys(vmSysTPIDR)
	case slotTPIDRRO:
		return c.be.getSys(vmSysTPIDRRO)
	case slotFPCR:
		return c.be.getReg(vmRegFPCR)
	case slotFPSR:
		return c.be.getReg(vmRegFPSR)
	}
	return c.be.getReg(vmReg(slot))
}

func (c *vmVCPU) setSlot(slot int, v uint64) {
	switch slot {
	case slotSP:
		c.be.setSys(vmSysSPEL0, v)
	case slotTPIDR:
		c.be.setSys(vmSysTPIDR, v)
	case slotTPIDRRO:
		c.be.setSys(vmSysTPIDRRO, v)
	case slotFPCR:
		c.be.setReg(vmRegFPCR, v)
	case slotFPSR:
		c.be.setReg(vmRegFPSR, v)
	default:
		c.be.setReg(vmReg(slot), v)
	}
}

// vmRegState is the architectural register state of one guest thread.
type vmRegState struct {
	slot       [slotCount]uint64
	pc, pstate uint64
	v          [32][16]byte
}

// vmContext holds a thread's register state and tracks whether its live registers sit on a vCPU.
type vmContext struct {
	st               vmRegState
	vcpu             atomic.Pointer[vmVCPU] // non-nil while this context is currently loaded on vcpu
	valid, dirty     uint64
	fpValid, fpDirty bool
}

func newVMContext() *vmContext {
	return &vmContext{valid: slotsAll, fpValid: true}
}

// get reads a register slot; must be called on ctx.vcpu's OS thread if ctx.vcpu != nil.
func (ctx *vmContext) get(slot int) uint64 {
	if bit := uint64(1) << slot; ctx.valid&bit == 0 {
		if c := ctx.vcpu.Load(); c != nil {
			ctx.st.slot[slot] = c.getSlot(slot)
			ctx.valid |= bit
		}
	}
	return ctx.st.slot[slot]
}

func (ctx *vmContext) set(slot int, v uint64) {
	ctx.st.slot[slot] = v
	ctx.valid |= 1 << slot
	ctx.dirty |= 1 << slot
}

// routine runs an EL1 helper routine in vmKernelCode that takes c.simdVA in x0 and ends in brk #vmTrapStub.
func (c *vmVCPU) routine(ctx *vmContext, at uint64) {
	x0 := ctx.get(0)
	c.be.setReg(vmRegX0, c.simdVA)
	for {
		c.be.setReg(vmRegPC, vmKernelCode+at)
		c.be.setReg(vmRegCPSR, vmEL1h)
		exit, err := c.be.run(false)
		if err != nil {
			stopf("virtualization: helper routine at %#x failed: %v", at, err)
		}
		vm.exits.Add(1)
		if exit.kind == vmExitInterrupted {
			continue
		}
		if exit.kind != vmExitDebug || exit.syndrome>>26 != 0x3C || exit.syndrome&0xFFFF != vmTrapStub {
			stopf("virtualization: helper routine at %#x left with kind %d syndrome %#x at %#x", at, exit.kind, exit.syndrome, c.be.getReg(vmRegPC))
		}
		break
	}
	c.be.setReg(vmRegX0, x0)
}

func (ctx *vmContext) syncVectors() {
	if c := ctx.vcpu.Load(); c != nil && !ctx.fpValid {
		c.routine(ctx, vmStubSave)
		for i := range ctx.st.v {
			copy(ctx.st.v[i][:], c.simdData[16*i:])
		}
		ctx.fpValid = true
	}
}

func (ctx *vmContext) syncAll() {
	if ctx.vcpu.Load() == nil {
		return
	}
	for slot := range slotCount {
		ctx.get(slot)
	}
	ctx.syncVectors()
}

// detachLoaded syncs the currently loaded context out of c's hardware registers into RAM and detaches it.
// Must be called on c's OS thread.
func (c *vmVCPU) detachLoaded() {
	if old := c.loadedCtx; old != nil {
		old.syncAll()
		old.valid, old.dirty, old.fpValid, old.fpDirty = slotsAll, 0, true, false
		c.loadedCtx = nil
		old.vcpu.Store(nil)
	}
}

// detachCtx ensures ctx is synced to RAM and not loaded on any vCPU, safe both in single-core
// mode and while holding Machine.mu in multi-core mode.
func detachCtx(ctx *vmContext) {
	if ctx == nil {
		return
	}
	onCtx(ctx, func() {
		if c := ctx.vcpu.Load(); c != nil {
			if c.loadedCtx == ctx {
				c.detachLoaded()
			} else {
				ctx.vcpu.Store(nil)
			}
		}
	})
}

// load prepares c's hardware registers for executing (e, ctx) on c's OS thread.
func (c *vmVCPU) load(e *vmEngine, ctx *vmContext) {
	if c.loadedCtx != ctx {
		if old := c.loadedCtx; old != nil {
			c.detachLoaded()
			vm.switches.Add(1)
		}
		if prev := ctx.vcpu.Load(); prev != nil && prev != c {
			detachCtx(ctx)
		}
		c.loadedCtx = ctx
		ctx.valid, ctx.dirty, ctx.fpValid, ctx.fpDirty = slotsAll, slotsAll, true, true
		ctx.vcpu.Store(c)
	}
	if c.loadedSpaceID != e.id {
		c.loadedSpaceID = e.id
		c.be.setSys(vmSysTTBR0, e.ttbr0)
		if c.asidOwner[e.asid] != e.id {
			c.needFlush = true
			c.asidOwner[e.asid] = e.id
		}
	}
	if len(c.seenTLBGen) > 256 {
		clear(c.seenTLBGen)
		clear(c.seenICacheGen)
	}
	if g := e.tlbGen.Load(); c.seenTLBGen[e.id] != g {
		c.needFlush = true
		c.seenTLBGen[e.id] = g
	}
	if g := e.icacheGen.Load(); c.seenICacheGen[e.id] != g {
		c.needICache = true
		c.seenICacheGen[e.id] = g
	}
}

// enter flushes dirty registers and SIMD state to c's hardware registers and sets PC/CPSR (or EL1 flush stub).
// Must be called on c's OS thread after c.load(e, ctx).
func (c *vmVCPU) enter(ctx *vmContext, guestCPUID uint32) (didFlush, didICache bool) {
	// Populate TPIDR_EL0[19:0] with the guest CPU number (cluster 0, bits [11:0] = cpu_number),
	// matching XNU arm64/machine_machdep.h (_os_cpu_number / _os_cpu_cluster_number).
	wantTPIDR := (ctx.get(slotTPIDR) &^ 0xFFFFF) | uint64(guestCPUID&0xFFF)
	if ctx.st.slot[slotTPIDR] != wantTPIDR {
		ctx.set(slotTPIDR, wantTPIDR)
	}
	if ctx.fpDirty {
		for i := range ctx.st.v {
			copy(c.simdData[16*i:], ctx.st.v[i][:])
		}
		c.routine(ctx, vmStubLoad)
		ctx.fpDirty, ctx.fpValid = false, true
	}
	for slot := 0; ctx.dirty != 0; slot++ {
		if bit := uint64(1) << slot; ctx.dirty&bit != 0 {
			c.setSlot(slot, ctx.st.slot[slot])
			ctx.dirty &^= bit
		}
	}
	didFlush, didICache = c.needFlush, c.needICache
	c.needFlush, c.needICache = false, false
	if !didFlush && !didICache {
		c.be.setReg(vmRegPC, ctx.st.pc)
		c.be.setReg(vmRegCPSR, ctx.st.pstate)
		return false, false
	}
	// Transition through EL1 to flush the TLB, the instruction cache or both before returning to EL0.
	c.be.setSys(vmSysELR, ctx.st.pc)
	c.be.setSys(vmSysSPSR, ctx.st.pstate)
	c.be.setReg(vmRegCPSR, vmEL1h)
	switch {
	case !didFlush:
		vm.icacheFlushes.Add(1)
		c.be.setReg(vmRegPC, vmKernelCode+vmStubICache)
	case didICache:
		vm.flushes.Add(1)
		c.be.setReg(vmRegPC, vmKernelCode+vmStubFlushI)
	default:
		vm.flushes.Add(1)
		c.be.setReg(vmRegPC, vmKernelCode+vmStubFlush)
	}
	return didFlush, didICache
}

type vmPage struct {
	mem    []byte
	ipa    uint64
	prot   uint32
	shared *vmSharedChunk
	common bool // a frame others may point at too (vmNewFrame), which this space may not write until it has its own (ownLocked)
}

type vmEngine struct {
	h     hooks
	id    uint64
	asid  uint8
	ttbr0 uint64

	// Address space memory state (protected by memMu).
	memMu      sync.Mutex
	root       uint64
	tablePages []uint64 // 16 KiB backing frames for page tables
	freeTables []uint64 // unused 4 KiB tables carved from tablePages (4 KiB granule)
	pages      map[uint64]*vmPage

	tlbGen    atomic.Uint64
	icacheGen atomic.Uint64

	// Thread register contexts: curCtx is the active context for reg()/setReg() calls (bound under m.mu).
	curCtx      *vmContext
	defaultCtx  *vmContext // fallback context when no newContext() was called (unit tests, kext)
	contexts    map[uintptr]*vmContext
	lastContext uintptr

	stopped, running atomic.Bool
	activeVCPU       atomic.Pointer[vmVCPU] // single-core stop() target
}

func newVMEngine(h hooks) (engine, error) {
	if err := vmSetup(); err != nil {
		return nil, err
	}
	vm.memMu.Lock()
	id, asid := vm.asids.allocate()
	vm.memMu.Unlock()

	def := newVMContext()
	e := &vmEngine{
		h:          h,
		id:         id,
		asid:       asid,
		curCtx:     def,
		defaultCtx: def,
		pages:      map[uint64]*vmPage{},
		contexts:   map[uintptr]*vmContext{},
	}
	e.memMu.Lock()
	e.root = e.allocTableLocked()
	e.ttbr0 = e.root | uint64(asid)<<48
	e.memMu.Unlock()
	return e, nil
}

func (e *vmEngine) nativeMMU() bool { return true }

func (e *vmEngine) allocTableLocked() uint64 {
	if n := len(e.freeTables); n > 0 {
		t := e.freeTables[n-1]
		e.freeTables = e.freeTables[:n-1]
		return t
	}
	chunk := vmAllocPage()
	e.tablePages = append(e.tablePages, chunk)
	for t := chunk + vmPageSize - vm.gran; t > chunk; t -= vm.gran {
		e.freeTables = append(e.freeTables, t)
	}
	return chunk
}

func (e *vmEngine) releaseSharedPageLocked(pg *vmPage) {
	chunk := pg.shared
	if chunk == nil {
		return
	}
	chunk.refs--
	if chunk.refs <= 0 {
		if err := vm.host.unmapRegion(chunk.slot, chunk.ipa, chunk.size); err != nil {
			stopf("virtualization mem_unmap shared %#x+%#x: %v", chunk.ipa, chunk.size, err)
		}
		vm.sharedIPA.release(chunk.ipa, chunk.size)
		vm.slots.release(chunk.slot)
		delete(vm.shared, chunk.host)
	}
}

func (e *vmEngine) close() {
	vmQuiesceSpace(e, vmCurrentVCPU(), false)

	// Detach any context of this engine still sitting on a vCPU.
	detachCtx(e.defaultCtx)
	for _, ctx := range e.contexts {
		detachCtx(ctx)
	}

	e.memMu.Lock()
	pages := e.pages
	tablePages := e.tablePages
	e.pages, e.tablePages, e.freeTables = nil, nil, nil
	e.memMu.Unlock()
	if pages == nil {
		return
	}

	vm.memMu.Lock()
	defer vm.memMu.Unlock()
	for _, pg := range pages {
		e.releasePageLocked(pg)
	}
	for _, chunk := range tablePages {
		vmReleasePageLocked(chunk)
	}
	vm.asids.release(e.asid)
}

// ---- registers ----

func (st *vmRegState) reg(id int, get func(slot int) uint64) uint64 {
	switch id {
	case regPC:
		return st.pc
	case regNZCV:
		return st.pstate & 0xF0000000
	case regCPACREL1:
		return 3 << 20
	}
	return get(vmSlot(id))
}

func (st *vmRegState) setReg(id int, v uint64, set func(slot int, v uint64)) {
	switch id {
	case regPC:
		st.pc = v
	case regNZCV:
		st.pstate = st.pstate&^0xF0000000 | v&0xF0000000
	case regCPACREL1:
		if v != 3<<20 {
			stopf("virtualization: CPACR_EL1 %#x", v)
		}
	default:
		set(vmSlot(id), v)
	}
}

func vmSlot(id int) int {
	switch {
	case id >= regX0 && id < regX0+29:
		return id - regX0
	case id == regX29:
		return 29
	case id == regLR:
		return 30
	case id == regSP:
		return slotSP
	case id == regTPIDRRO:
		return slotTPIDRRO
	case id == regFPCR:
		return slotFPCR
	case id == regFPSR:
		return slotFPSR
	case id == regTPIDRRO-1:
		return slotTPIDR
	}
	panic(stop{message: fmt.Sprintf("virtualization: register %d", id)})
}

// onCtx runs fn with ctx's registers accessible: inline if ctx is in RAM or on the current vCPU,
// waiting for a multi-core worker vCPU to sync and detach ctx if it is running on another core,
// or dispatching to an idle vCPU's work queue in single-core mode.
func onCtx(ctx *vmContext, fn func()) {
	for {
		c := ctx.vcpu.Load()
		if c == nil || c == vmCurrentVCPU() {
			fn()
			return
		}
		if c.inWorker.Load() {
			c.waitOutOfGuest(nil, true)
			continue
		}
		// A worker that asks of a context a vCPU that runs no guests has loaded (the kexts',
		// after the spare ran them for the coordinator) has it given back to RAM, at once, and
		// not each register sent for: a kext call saves some seventy of them, each a round
		// trip to that vCPU's thread, with the machine's lock held.
		if self := vmCurrentVCPU(); self != nil && self.inWorker.Load() {
			c.do(func() { detachCtx(ctx) })
			continue
		}
		c.do(fn)
		return
	}
}

func (e *vmEngine) bindContext(ctxID uintptr) *vmContext {
	ctx := e.contexts[ctxID]
	if ctx == nil {
		ctx = e.defaultCtx
	}
	e.curCtx = ctx
	return ctx
}

// ctxHere says whether ctx's registers may be used on the calling thread without onCtx: they
// are in memory, or on the vCPU the caller runs on. reg and setReg check it first, so that what
// a system call's handler reads and writes takes no closure, which would be on the heap.
func ctxHere(ctx *vmContext) bool {
	c := ctx.vcpu.Load()
	return c == nil || c == vmCurrentVCPU()
}

func (e *vmEngine) reg(id int) uint64 {
	return ctxReg(e.curCtx, id)
}

func (e *vmEngine) setReg(id int, v uint64) {
	ctxSetReg(e.curCtx, id, v)
}

func ctxReg(ctx *vmContext, id int) uint64 {
	if ctxHere(ctx) {
		return ctx.st.reg(id, ctx.get)
	}
	var v uint64
	onCtx(ctx, func() { v = ctx.st.reg(id, ctx.get) })
	return v
}

func ctxSetReg(ctx *vmContext, id int, v uint64) {
	if ctxHere(ctx) {
		ctx.st.setReg(id, v, ctx.set)
		return
	}
	onCtx(ctx, func() { ctx.st.setReg(id, v, ctx.set) })
}

func (e *vmEngine) regBytes(id int, v []byte) {
	ctx := e.curCtx
	onCtx(ctx, func() {
		ctx.syncVectors()
		copy(v, ctx.st.v[id-regV0][:])
	})
}

func (e *vmEngine) setRegBytes(id int, v []byte) {
	ctx := e.curCtx
	onCtx(ctx, func() {
		ctx.syncVectors()
		copy(ctx.st.v[id-regV0][:], v)
		ctx.fpDirty = true
	})
}

func (e *vmEngine) newContext() uintptr {
	e.lastContext++
	ctx := newVMContext()
	e.contexts[e.lastContext] = ctx
	if e.curCtx == e.defaultCtx && len(e.contexts) == 1 {
		// Copy any initial state written to defaultCtx (e.g. before first thread) and bind it.
		onCtx(e.defaultCtx, func() {
			e.defaultCtx.syncAll()
			ctx.st = e.defaultCtx.st
		})
		e.curCtx = ctx
	}
	return e.lastContext
}

func (e *vmEngine) save(context uintptr) {
	dst := e.contexts[context]
	src := e.curCtx
	if dst != src {
		detachCtx(dst)
	}
	onCtx(src, func() {
		src.syncAll()
		if dst != src {
			dst.st = src.st
			dst.valid, dst.dirty, dst.fpValid, dst.fpDirty = slotsAll, 0, true, false
		}
	})
}

func (e *vmEngine) restore(context uintptr) {
	ctx := e.contexts[context]
	e.curCtx = ctx
}

func (e *vmEngine) freeContext(context uintptr) {
	ctx := e.contexts[context]
	if ctx != nil {
		detachCtx(ctx)
		if e.curCtx == ctx {
			e.curCtx = e.defaultCtx
		}
		delete(e.contexts, context)
	}
}

func (e *vmEngine) contextReg(context uintptr, id int) uint64 {
	return ctxReg(e.contexts[context], id)
}

func (e *vmEngine) setContextReg(context uintptr, id int, v uint64) {
	ctxSetReg(e.contexts[context], id, v)
}

func (e *vmEngine) contextRegBytes(context uintptr, id int, v []byte) {
	ctx := e.contexts[context]
	onCtx(ctx, func() {
		ctx.syncVectors()
		copy(v, ctx.st.v[id-regV0][:])
	})
}

func (e *vmEngine) setContextRegBytes(context uintptr, id int, v []byte) {
	ctx := e.contexts[context]
	onCtx(ctx, func() {
		ctx.syncVectors()
		copy(ctx.st.v[id-regV0][:], v)
		ctx.fpDirty = true
	})
}

// idRegister is what the vCPUs' ID register of CRm and op2 holds, of those read.
func (e *vmEngine) idRegister(crm, op2 uint32) (uint64, bool) {
	v, ok := vm.idRegs[[2]uint32{crm, op2}]
	return v, ok
}

// writeContextRegsBatch restores every architectural register of a snapshot thread into ctx in
// a single context lock/hop instead of dozens of per-register operations.
func (e *vmEngine) writeContextRegsBatch(context uintptr, r threadRegsSnap) {
	ctx := e.contexts[context]
	onCtx(ctx, func() {
		st := &ctx.st
		for i := range r.X {
			st.slot[i] = r.X[i]
		}
		st.slot[29] = r.X29
		st.slot[30] = r.LR
		st.slot[slotSP] = r.SP
		st.pc = r.PC
		st.pstate = st.pstate&^0xF0000000 | r.NZCV&0xF0000000
		st.slot[slotTPIDR] = r.TPIDR
		st.slot[slotTPIDRRO] = r.TPIDRRO
		st.slot[slotFPCR] = r.FPCR
		st.slot[slotFPSR] = r.FPSR
		st.v = r.V
		ctx.fpDirty = true
	})
}

func (e *vmEngine) setCPReg(crn, crm, op0, op1, op2 uint32, v uint64) {
	stopf("virtualization: system register %d %d %d %d %d", op0, op1, crn, crm, op2)
}

// ---- memory (Stage-1 page tables: 3 levels of 16 KiB or 4 levels of 4 KiB) ----

func storeDesc(table []byte, idx uint64, val uint64) {
	atomic.StoreUint64((*uint64)(unsafe.Pointer(&table[idx*8])), val)
}

// l3TableLocked returns the L3 page table covering the 16 KiB guest page vpn.
// Caller must hold e.memMu.
func (e *vmEngine) l3TableLocked(vpn uint64, create bool) []byte {
	va := vpn * vmPageSize
	shifts, levels, mask := [3]uint64{39, 30, 21}, 3, uint64(0x1FF) // 4 KiB: L0, L1, L2
	if vm.gran == vmPageSize {
		shifts, levels, mask = [3]uint64{36, 25}, 2, 0x7FF // 16 KiB: L1, L2
	}
	table := e.root
	for _, shift := range shifts[:levels] {
		idx := (va >> shift) & mask
		tbl := vmTableAt(table)
		next := le.Uint64(tbl[idx*8:])
		if next&1 == 0 {
			if !create {
				return nil
			}
			next = e.allocTableLocked() | 3
			storeDesc(tbl, idx, next)
		}
		table = next &^ (vm.gran - 1)
	}
	return vmTableAt(table)
}

// pointLocked writes the L3 leaf descriptors for the 16 KiB guest page vpn: one of 16 KiB, or
// four contiguous ones of 4 KiB. PROT_NONE (prot == 0) is marked invalid so all accesses fault;
// execute-only (prot == 4) uses AP[2:1]=00 with UXN=0 so EL0 instruction fetch succeeds while EL0
// data reads/writes fault.
func (e *vmEngine) pointLocked(vpn uint64, pg *vmPage) {
	l3 := e.l3TableLocked(vpn, pg != nil)
	if l3 == nil {
		return
	}
	va := vpn * vmPageSize
	baseIdx := (va / vm.gran) & (vm.gran/8 - 1) // a multiple of 4 with 4 KiB
	var baseBits uint64
	if pg != nil && pg.common && pg.prot&2 != 0 {
		stopf("virtualization: %#x would be written in a frame others point at", vpn*vmPageSize)
	}
	if pg != nil && pg.prot != 0 {
		// Valid page (3), SH=3 (Inner Shareable), AF=1, nG=1 (ASID), PXN=1.
		baseBits = 3 | 3<<8 | 1<<10 | 1<<11 | 1<<53
		if pg.prot&3 != 0 {
			baseBits |= 1 << 6 // AP[1]=1: EL0 data access allowed
			if pg.prot&2 == 0 {
				baseBits |= 1 << 7 // AP[2]=1: read-only
			}
		}
		if pg.prot&4 == 0 {
			baseBits |= 1 << 54 // UXN=1: non-executable
		}
	}
	for k := range vmPageSize / vm.gran {
		var desc uint64
		if baseBits != 0 {
			desc = (pg.ipa + k*vm.gran) | baseBits
		}
		storeDesc(l3, baseIdx+k, desc)
	}
}

func vmPages(addr, size uint64, what string) (first, count uint64) {
	if addr%vmPageSize != 0 || size%vmPageSize != 0 || addr+size > 1<<47 {
		stopf("virtualization %s %#x+%#x: not whole pages of the address space", what, addr, size)
	}
	return addr / vmPageSize, size / vmPageSize
}

type vmPageRestore struct {
	vpn   uint64
	prot  uint32
	data  []byte // nil means zero-filled page
	zero  bool   // explicitly zero if already mapped and data == nil
	frame uint64 // if not 0, a frame others may point at too (vmNewFrame), held by the caller, that the page points at instead of data
}

// restorePagesBatch maps, protects, and populates a batch of snapshot pages under one memMu
// lock acquisition instead of thousands of per-page lock/unlock cycles during snapshot restore.
func (e *vmEngine) restorePagesBatch(pages []vmPageRestore) {
	if len(pages) == 0 {
		return
	}
	e.memMu.Lock()
	defer e.memMu.Unlock()
	var icacheChanged, tlbChanged bool
	// The pages are placed one by one, and their contents copied after, in parallel: the copying
	// is most of a restore's time, and each page's is its own.
	type fill struct {
		mem, data []byte // data nil: zero mem
		exec      bool
	}
	fills := make([]fill, 0, len(pages))
	for _, item := range pages {
		pg := e.pages[item.vpn]
		if pg == nil && item.frame != 0 {
			vm.memMu.Lock()
			if vm.frames[item.frame] <= 0 {
				vm.memMu.Unlock()
				stopf("virtualization restore %#x: frame %#x is no frame that is held", item.vpn*vmPageSize, item.frame)
			}
			vm.frames[item.frame]++
			vm.memMu.Unlock()
			pg = &vmPage{mem: vmPageAt(item.frame), ipa: item.frame, prot: item.prot, common: true}
			e.pages[item.vpn] = pg
			e.pointLocked(item.vpn, pg)
			icacheChanged = icacheChanged || item.prot&4 != 0
			continue
		}
		if pg == nil {
			ipa := vmAllocPage()
			pg = &vmPage{mem: vmPageAt(ipa), ipa: ipa, prot: item.prot}
			if len(item.data) > 0 {
				fills = append(fills, fill{pg.mem, item.data, item.prot&4 != 0})
				icacheChanged = icacheChanged || item.prot&4 != 0
			}
			e.pages[item.vpn] = pg
			e.pointLocked(item.vpn, pg)
			continue
		}
		if (len(item.data) > 0 || item.zero || item.prot&2 != 0) && e.ownLocked(item.vpn, pg) {
			tlbChanged = true
		}
		if pg.prot != item.prot {
			pg.prot = item.prot
			e.pointLocked(item.vpn, pg)
			tlbChanged = true
		}
		if len(item.data) > 0 || item.zero {
			fills = append(fills, fill{pg.mem, item.data, pg.prot&4 != 0})
			icacheChanged = icacheChanged || pg.prot&4 != 0
		}
	}
	workers := min(runtime.NumCPU(), (len(fills)+255)/256)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := w; i < len(fills); i += workers {
				f := fills[i]
				if f.data != nil {
					copy(f.mem, f.data)
				} else {
					clear(f.mem)
				}
				if f.exec {
					vm.host.icacheInvalidate(unsafe.Pointer(&f.mem[0]), vmPageSize)
				}
			}
		})
	}
	wg.Wait()
	if icacheChanged {
		e.icacheGen.Add(1)
	}
	if tlbChanged {
		e.tlbGen.Add(1)
	}
}

func (e *vmEngine) memMap(addr, size uint64, prot uint32) {
	first, count := vmPages(addr, size, "mem_map")
	e.memMu.Lock()
	defer e.memMu.Unlock()
	for vpn := first; vpn < first+count; vpn++ {
		if e.pages[vpn] != nil {
			stopf("virtualization mem_map %#x+%#x: %#x is mapped", addr, size, vpn*vmPageSize)
		}
		ipa := vmAllocPage()
		pg := &vmPage{mem: vmPageAt(ipa), ipa: ipa, prot: prot}
		e.pages[vpn] = pg
		e.pointLocked(vpn, pg)
	}
}

// memMapData fills each page before pointing to it: a page pointed to and then written could be
// run, empty, by another vCPU of the space that reaches it in between, as threads that call the
// same function at once do.
func (e *vmEngine) memMapData(addr, size uint64, data []byte, prot uint32) {
	first, count := vmPages(addr, size, "mem_map")
	e.memMu.Lock()
	defer e.memMu.Unlock()
	for i, vpn := uint64(0), first; vpn < first+count; i, vpn = i+1, vpn+1 {
		if e.pages[vpn] != nil {
			stopf("virtualization mem_map %#x+%#x: %#x is mapped", addr, size, vpn*vmPageSize)
		}
		ipa := vmAllocPage()
		pg := &vmPage{mem: vmPageAt(ipa), ipa: ipa, prot: prot}
		if o := i * vmPageSize; o < uint64(len(data)) {
			copy(pg.mem, data[o:])
		}
		if prot&4 != 0 {
			vm.host.icacheInvalidate(unsafe.Pointer(&pg.mem[0]), vmPageSize)
		}
		e.pages[vpn] = pg
		e.pointLocked(vpn, pg)
	}
	if prot&4 != 0 {
		e.icacheGen.Add(1)
	}
}

// memMapFrames points pages at frames others may point at too (vmNewFrame), one each, taking
// a reference to each. They are not writable: prot has no write.
func (e *vmEngine) memMapFrames(addr uint64, frames []uint64, prot uint32) {
	first, _ := vmPages(addr, uint64(len(frames))*vmPageSize, "mem_map")
	e.memMu.Lock()
	defer e.memMu.Unlock()
	vm.memMu.Lock()
	for _, ipa := range frames {
		if vm.frames[ipa] <= 0 {
			vm.memMu.Unlock()
			stopf("virtualization mem_map %#x: frame %#x is no frame that is held", addr, ipa)
		}
		vm.frames[ipa]++
	}
	vm.memMu.Unlock()
	for i, ipa := range frames {
		vpn := first + uint64(i)
		if e.pages[vpn] != nil {
			stopf("virtualization mem_map %#x: %#x is mapped", addr, vpn*vmPageSize)
		}
		pg := &vmPage{mem: vmPageAt(ipa), ipa: ipa, prot: prot, common: true}
		e.pages[vpn] = pg
		e.pointLocked(vpn, pg)
	}
	if prot&4 != 0 {
		e.icacheGen.Add(1)
	}
}

func (e *vmEngine) newFrame(data []byte) (uint64, []byte) {
	ipa := vmNewFrame(data)
	return ipa, vmPageAt(ipa)[:vmPageSize:vmPageSize]
}
func (e *vmEngine) releaseFrame(ipa uint64) { vmReleaseFrame(ipa) }

// ownLocked gives a page that points at a frame others may point at too a frame of its own,
// with what that one holds, before the page is written or made writable; and says whether it
// did. The caller makes the space forget its translations (tlbGen, then vmQuiesceSpace) before
// the page is written: until then a vCPU of the space may read the old frame, which holds the
// same.
func (e *vmEngine) ownLocked(vpn uint64, pg *vmPage) bool {
	if !pg.common {
		return false
	}
	ipa := vmAllocPage()
	mem := vmPageAt(ipa)
	copy(mem, pg.mem)
	if pg.prot&4 != 0 {
		vm.host.icacheInvalidate(unsafe.Pointer(&mem[0]), vmPageSize)
	}
	vmReleaseFrame(pg.ipa)
	pg.ipa, pg.mem, pg.common = ipa, mem, false
	e.pointLocked(vpn, pg)
	return true
}

// ownRangeLocked is ownLocked of every page of n bytes at addr that is mapped.
func (e *vmEngine) ownRangeLocked(addr uint64, n int) bool {
	owned := false
	for vpn := addr / vmPageSize; n > 0 && vpn <= (addr+uint64(n)-1)/vmPageSize; vpn++ {
		if pg := e.pages[vpn]; pg != nil && e.ownLocked(vpn, pg) {
			owned = true
		}
	}
	return owned
}

func (e *vmEngine) memMapHost(addr uint64, backing []byte, off, size uint64, prot uint32) {
	first, count := vmPages(addr, size, "mem_map_ptr")
	if len(backing) == 0 || off%vmPageSize != 0 || off+size > uint64(len(backing)) {
		stopf("virtualization mem_map_ptr %#x: invalid backing slice off=%#x size=%#x len=%#x", addr, off, size, len(backing))
	}
	base := uintptr(unsafe.Pointer(&backing[0]))
	if uint64(base)%vm.hostPage != 0 {
		stopf("virtualization mem_map_ptr %#x: host backing at %#x is not page aligned", addr, base)
	}
	chunkSize := max(vmSharedChunkSize, vm.hostPage)

	e.memMu.Lock()
	defer e.memMu.Unlock()

	for i := range count {
		if e.pages[first+i] != nil {
			stopf("virtualization mem_map_ptr %#x: %#x is mapped", addr, (first+i)*vmPageSize)
		}
	}

	added := make([]*vmPage, count)
	func() {
		vm.memMu.Lock()
		defer vm.memMu.Unlock()
		for i := range count {
			pageOff := off + i*vmPageSize
			chunkOff := (pageOff / chunkSize) * chunkSize
			chunkLen := min(chunkSize, uint64(len(backing))-chunkOff)
			if chunkLen%vm.hostPage != 0 {
				stopf("virtualization mem_map_ptr %#x: chunk length %#x not aligned to host page %#x", addr, chunkLen, vm.hostPage)
			}
			chunkHost := base + uintptr(chunkOff)
			chunk := vm.shared[chunkHost]
			if chunk == nil {
				slot, err := vm.slots.allocate()
				if err != nil {
					stopf("virtualization mem_map_ptr: %v", err)
				}
				ipa, err := vm.sharedIPA.allocate(chunkLen)
				if err != nil {
					vm.slots.release(slot)
					stopf("virtualization mem_map_ptr: %v", err)
				}
				if err := vm.host.mapRegion(slot, ipa, unsafe.Pointer(&backing[chunkOff]), chunkLen); err != nil {
					vm.sharedIPA.release(ipa, chunkLen)
					vm.slots.release(slot)
					stopf("virtualization mem_map_ptr: %v", err)
				}
				chunk = &vmSharedChunk{host: chunkHost, ipa: ipa, size: chunkLen, slot: slot}
				vm.shared[chunkHost] = chunk
			}
			chunk.refs++
			pg := &vmPage{
				mem:    backing[pageOff : pageOff+vmPageSize],
				ipa:    chunk.ipa + (pageOff - chunkOff),
				prot:   prot,
				shared: chunk,
			}
			e.pages[first+i] = pg
			added[i] = pg
		}
	}()

	for i, pg := range added {
		e.pointLocked(first+uint64(i), pg)
	}
}

// memProtect sets the protection of mapped pages. Only a page whose protection changes has a
// translation the TLB could hold stale, so only then are the space's translations forgotten (and
// its other vCPUs made to leave it); and only a page made executable has the instruction cache
// made new for it. Code written into a page that stayed executable was made new when written
// (memWrite), or is the guest's to make new, as on a real machine.
func (e *vmEngine) memProtect(addr, size uint64, prot uint32) {
	first, count := vmPages(addr, size, "mem_protect")
	e.memMu.Lock()
	changed, madeExec := false, false
	for vpn := first; vpn < first+count; vpn++ {
		pg := e.pages[vpn]
		if pg == nil {
			e.memMu.Unlock()
			stopf("virtualization mem_protect %#x+%#x: %#x is not mapped", addr, size, vpn*vmPageSize)
		}
		if pg.prot == prot {
			continue // a writable one is its own already: pointLocked allows no other
		}
		if prot&2 != 0 {
			e.ownLocked(vpn, pg) // made writable: its own, before it can be written
		}
		if prot&4 != 0 && pg.prot&4 == 0 {
			vm.host.icacheInvalidate(unsafe.Pointer(&pg.mem[0]), vmPageSize)
			madeExec = true
		}
		pg.prot = prot
		e.pointLocked(vpn, pg)
		changed = true
	}
	if madeExec {
		e.icacheGen.Add(1)
	}
	if !changed {
		e.memMu.Unlock()
		return
	}
	e.tlbGen.Add(1)
	e.memMu.Unlock()
	vmQuiesceSpace(e, vmCurrentVCPU(), false)
}

func (e *vmEngine) forgetTranslations() {
	e.tlbGen.Add(1)
	vmQuiesceSpace(e, vmCurrentVCPU(), false)
}

func (e *vmEngine) forgetCode() {}

func (e *vmEngine) memUnmap(addr, size uint64) {
	first, count := vmPages(addr, size, "mem_unmap")
	removed := make([]*vmPage, 0, count)
	e.memMu.Lock()
	for vpn := first; vpn < first+count; vpn++ {
		pg := e.pages[vpn]
		if pg == nil {
			e.memMu.Unlock()
			stopf("virtualization mem_unmap %#x+%#x: %#x is not mapped", addr, size, vpn*vmPageSize)
		}
		e.pointLocked(vpn, nil)
		delete(e.pages, vpn)
		removed = append(removed, pg)
	}
	e.tlbGen.Add(1)
	e.memMu.Unlock()

	// Ensure no other vCPU is still executing in this address space with a stale TLB entry before freeing IPAs.
	vmQuiesceSpace(e, vmCurrentVCPU(), false)

	vm.memMu.Lock()
	defer vm.memMu.Unlock()
	for _, pg := range removed {
		e.releasePageLocked(pg)
	}
}

func (e *vmEngine) memRead(addr uint64, n int) ([]byte, error) {
	out := make([]byte, n)
	return out, e.memReadInto(addr, out)
}

func (e *vmEngine) codePage(addr uint64) []byte {
	e.memMu.Lock()
	pg := e.pages[(addr&tbiMask)/vmPageSize]
	e.memMu.Unlock()
	if pg == nil {
		return nil
	}
	return pg.mem
}

func (e *vmEngine) memReadInto(addr uint64, out []byte) error {
	e.memMu.Lock()
	defer e.memMu.Unlock()
	cur, dst := addr, out
	for len(dst) > 0 {
		pg := e.pages[cur/vmPageSize]
		if pg == nil {
			return errors.New("read of unmapped memory")
		}
		n := copy(dst, pg.mem[cur%vmPageSize:])
		cur, dst = cur+uint64(n), dst[n:]
	}
	return nil
}

func (e *vmEngine) memWrite(addr uint64, data []byte) {
	e.memMu.Lock()
	if e.ownRangeLocked(addr, len(data)) {
		e.tlbGen.Add(1)
		e.memMu.Unlock()
		vmQuiesceSpace(e, vmCurrentVCPU(), false)
		e.memMu.Lock()
	}
	defer e.memMu.Unlock()
	at, src := addr, data
	wroteExec := false
	for len(src) > 0 {
		pg := e.pages[at/vmPageSize]
		if pg == nil {
			stopf("virtualization mem_write %#x+%#x: %#x is not mapped", addr, len(data), at)
		}
		off := at % vmPageSize
		n := copy(pg.mem[off:], src)
		if pg.prot&4 != 0 {
			vm.host.icacheInvalidate(unsafe.Pointer(&pg.mem[off]), uintptr(n))
			wroteExec = true
		}
		at, src = at+uint64(n), src[n:]
	}
	if wroteExec {
		e.icacheGen.Add(1)
	}
}

// memCopy copies n bytes of the space's memory at from to to, which does not overlap it, page to
// page, as memWrite writes: a page others point at is given one of its own first, and code
// written is made visible to instruction fetch. It says false, having copied some or none, if a
// page of either is not mapped; and, having copied none, if both have pages of memory shared
// with the host (memMapHost), which may be the same memory at two addresses: what is copied
// must be what was there before.
func (e *vmEngine) memCopy(to, from, n uint64) bool {
	e.memMu.Lock()
	shared := func(addr uint64) bool {
		for vpn := addr / vmPageSize; vpn <= (addr+n-1)/vmPageSize; vpn++ {
			if pg := e.pages[vpn]; pg != nil && pg.shared != nil {
				return true
			}
		}
		return false
	}
	if shared(to) && shared(from) {
		e.memMu.Unlock()
		return false
	}
	if e.ownRangeLocked(to, int(n)) {
		e.tlbGen.Add(1)
		e.memMu.Unlock()
		vmQuiesceSpace(e, vmCurrentVCPU(), false)
		e.memMu.Lock()
	}
	defer e.memMu.Unlock()
	wroteExec := false
	defer func() {
		if wroteExec {
			e.icacheGen.Add(1)
		}
	}()
	for n > 0 {
		src, dst := e.pages[from/vmPageSize], e.pages[to/vmPageSize]
		if src == nil || dst == nil {
			return false
		}
		off := to % vmPageSize
		k := min(n, vmPageSize-off, vmPageSize-from%vmPageSize)
		copy(dst.mem[off:off+k], src.mem[from%vmPageSize:])
		if dst.prot&4 != 0 {
			vm.host.icacheInvalidate(unsafe.Pointer(&dst.mem[off]), uintptr(k))
			wroteExec = true
		}
		from, to, n = from+k, to+k, n-k
	}
	return true
}

// ---- running ----

type vmError string

func (e vmError) Error() string { return string(e) }

// vmCapturedExit holds hardware state read immediately after be.run(true) on the vCPU's OS thread,
// before any SIMD save helper routine could overwrite EL1 PC/CPSR.
type vmCapturedExit struct {
	exit            vmExit
	cpsr, pc        uint64
	user            bool
	vectorTrap      bool
	elr, spsr       uint64
	esr, far        uint64
	retryFlush      bool
	needFlush       bool
	needICache      bool
	deadlineExpired bool
}

func (c *vmVCPU) captureExit(ctx *vmContext, exit vmExit, needFlush, needICache bool, hasDeadline bool) vmCapturedExit {
	ctx.valid, ctx.fpValid = ctx.valid&slotsHost, false
	cpsr := c.be.getReg(vmRegCPSR)
	pc := c.be.getReg(vmRegPC)
	user := cpsr&0xF == 0
	cap := vmCapturedExit{
		exit:            exit,
		cpsr:            cpsr,
		pc:              pc,
		user:            user,
		needFlush:       needFlush,
		needICache:      needICache,
		deadlineExpired: hasDeadline && c.be.deadlineExpired(),
	}
	// vectorTrap captures a trap the kernel's vectors took: where it came from and why.
	vectorTrap := func() {
		cap.vectorTrap = true
		cap.elr, cap.spsr = c.be.getSys(vmSysELR), c.be.getSys(vmSysSPSR)
		cap.esr, cap.far = c.be.getSys(vmSysESR), c.be.getSys(vmSysFAR)
		ctx.st.pc, ctx.st.pstate = cap.elr, cap.spsr
	}
	switch exit.kind {
	case vmExitInterrupted:
		if user {
			ctx.st.pc, ctx.st.pstate = pc, cpsr
		} else if pc >= vmKernelCode {
			cap.retryFlush = true
		} else if pc == vmVectors+0x400 {
			vectorTrap()
		}
	case vmExitDebug:
		ec := (exit.syndrome >> 26) & 0x3F
		imm := exit.syndrome & 0xFFFF
		if ec == 0x3C && !user && pc == vmVectors+0x400 && imm == vmTrapVector {
			vectorTrap()
		} else if ec == 0x3C && user {
			ctx.st.pc, ctx.st.pstate = pc, cpsr
		}
	case vmExitWFI:
		ctx.st.pc, ctx.st.pstate = pc+4, cpsr
	case vmExitSysReg:
		if user {
			ctx.st.pc, ctx.st.pstate = pc, cpsr
		}
	}
	return cap
}

// dispatchVectorTrap dispatches an EL0 synchronous exception captured at vmVectors+0x400.
func (e *vmEngine) dispatchVectorTrap(ctx *vmContext, cap vmCapturedExit) error {
	vm.traps.Add(1)
	if ctx.st.pstate&0xF != 0 {
		stopf("virtualization: exception at EL1, syndrome %#x at %#x address %#x", cap.esr, ctx.st.pc, cap.far)
	}
	switch class := cap.esr >> 26; class {
	case 0x15: // svc
		e.h.interrupt(2)
	case 0x3C: // brk (if routed via EL1)
		e.h.interrupt(7)
	case 0x00, 0x07, 0x18, 0x19, 0x1D, 0x3F: // UNDEF, FP/ASIMD, trapped MRS/MSR, SVE, PAC, AMX
		e.h.interrupt(1)
	case 0x20, 0x24: // instruction / data abort from lower EL
		far := cap.far
		kind := int32(23) // read
		if class == 0x20 {
			kind = 24 // fetch
		} else if cap.esr>>6&1 == 1 {
			kind = 22 // write
		}
		e.memMu.Lock()
		pg := e.pages[far&tbiMask/vmPageSize]
		var prot uint32
		if pg != nil {
			prot = pg.prot
		}
		e.memMu.Unlock()
		allowed := func(prot uint32) bool {
			switch kind {
			case 22: // write
				return prot&2 != 0
			case 24: // fetch
				return prot&4 != 0
			default: // read (23), which a page that may be written may be (pageAccess)
				return pageAccess(prot)&1 != 0
			}
		}
		switch status := cap.esr & 0x3F; {
		case status>>2 <= 2 && pg == nil: // translation fault on unmapped page
			if !e.h.unmapped(far, 1, kind == 22) {
				return vmError("unmapped memory")
			}
		case status>>2 <= 2 && prot != 0 && allowed(prot):
			// Another vCPU materialized this page while we waited for the kernel lock; retry in EL0.
			return nil
		case status>>2 == 3 && pg != nil && allowed(prot):
			// Another vCPU relaxed protections while we waited; retry after TLB flush.
			if c := vmCurrentVCPU(); c != nil {
				c.needFlush = true
			}
			return nil
		case status>>2 <= 3: // permission fault or PROT_NONE page
			if !e.h.protected(kind, far, 1) {
				return vmError("protected memory")
			}
		default:
			e.h.interrupt(uint32(0x100 | class))
		}
	default:
		e.h.interrupt(uint32(0x100 | class))
	}
	return nil
}

// dispatchExit handles a captured hardware exit on the current goroutine (under m.mu in multi-core mode).
// Returns (stopLoop, err).
func (e *vmEngine) dispatchExit(c *vmVCPU, ctx *vmContext, cap vmCapturedExit, until uint64) (bool, error) {
	switch cap.exit.kind {
	case vmExitInterrupted:
		if cap.retryFlush {
			c.needFlush = c.needFlush || cap.needFlush
			c.needICache = c.needICache || cap.needICache
		} else if cap.vectorTrap {
			if err := e.dispatchVectorTrap(ctx, cap); err != nil {
				return true, err
			}
		}
		return false, nil

	case vmExitDebug:
		ec := (cap.exit.syndrome >> 26) & 0x3F
		imm := cap.exit.syndrome & 0xFFFF
		switch {
		case cap.vectorTrap:
			if err := e.dispatchVectorTrap(ctx, cap); err != nil {
				return true, err
			}
		case ec == 0x3C && cap.user:
			if until != 0 && cap.pc == until && imm == vmTrapUntil {
				return true, nil
			}
			e.h.interrupt(7)
		default:
			return true, vmError(fmt.Sprintf("virtualization debug exit: syndrome %#x at pc %#x cpsr %#x", cap.exit.syndrome, cap.pc, cap.cpsr))
		}

	case vmExitWFI:
		runtime.Gosched()

	case vmExitSysReg:
		if !cap.user {
			return true, vmError(fmt.Sprintf("virtualization sysreg exit: syndrome %#x at pc %#x cpsr %#x", cap.exit.syndrome, cap.pc, cap.cpsr))
		}
		vm.traps.Add(1)
		e.h.interrupt(1)

	default:
		return true, vmError(fmt.Sprintf("virtualization exit: kind %d syndrome %#x pc %#x cpsr %#x detail %#x",
			cap.exit.kind, cap.exit.syndrome, cap.pc, cap.cpsr, cap.exit.detail))
	}
	return false, nil
}

func (e *vmEngine) start(begin, until, timeoutMicros uint64) (err error) {
	vmDo(func() {
		c := vmCurrentVCPU()
		err = e.runOnVCPU(c, e.curCtx, begin, until, timeoutMicros)
	})
	return err
}

func (e *vmEngine) startFor(begin, count uint64) (err error) {
	// Native CPUs use a 1 ms hardware timer quantum instead of slow software instruction counting.
	vmDo(func() {
		c := vmCurrentVCPU()
		err = e.runOnVCPU(c, e.curCtx, begin, 0, vmQuantumMicros)
	})
	return err
}

func (e *vmEngine) runOnVCPU(c *vmVCPU, ctx *vmContext, begin, until, timeoutMicros uint64) error {
	// Save/restore outer loaded context if runOnVCPU is invoked nested (e.g. kext execution from a guest syscall).
	outerCtx := c.loadedCtx
	nested := outerCtx != nil && outerCtx != ctx
	if nested {
		c.detachLoaded()
	}

	c.load(e, ctx)
	ctx.st.pc = begin
	e.stopped.Store(false)
	if until != 0 && begin == until {
		if nested {
			c.detachLoaded()
		}
		return nil
	}

	// If a stop PC was requested (used by unit tests), temporarily patch a BRK trap at until.
	if until != 0 {
		u := until & tbiMask
		e.memMu.Lock()
		pg := e.pages[u/vmPageSize]
		if pg != nil && e.ownLocked(u/vmPageSize, pg) {
			e.tlbGen.Add(1)
		}
		e.memMu.Unlock()
		if pg != nil && u%vmPageSize+4 <= vmPageSize {
			off := u % vmPageSize
			saved := le.Uint32(pg.mem[off:])
			le.PutUint32(pg.mem[off:], arm64BRK(vmTrapUntil))
			vm.host.icacheInvalidate(unsafe.Pointer(&pg.mem[off]), 4)
			e.icacheGen.Add(1)
			defer func() {
				le.PutUint32(pg.mem[off:], saved)
				vm.host.icacheInvalidate(unsafe.Pointer(&pg.mem[off]), 4)
				e.icacheGen.Add(1)
			}()
		}
	}

	prevDeadline := c.deadlineMicros
	if timeoutMicros != prevDeadline {
		c.be.setDeadline(timeoutMicros)
		c.deadlineMicros = timeoutMicros
		defer func() {
			c.be.setDeadline(prevDeadline)
			c.deadlineMicros = prevDeadline
		}()
	}

	if nested {
		defer func() {
			c.detachLoaded()
		}()
	}

	e.activeVCPU.Store(c)
	defer e.activeVCPU.Store(nil)

	for {
		if until != 0 && ctx.st.pc == until {
			return nil
		}
		c.load(e, ctx)
		needFlush, needICache := c.enter(ctx, 0)

		e.running.Store(true)
		if e.stopped.Load() {
			e.running.Store(false)
			c.needFlush = c.needFlush || needFlush
			c.needICache = c.needICache || needICache
			return nil
		}
		began := time.Now()
		exit, err := c.be.run(true)
		spent.guest.Add(int64(time.Since(began)))
		e.running.Store(false)
		if err != nil {
			return err
		}
		vm.exits.Add(1)

		cap := c.captureExit(ctx, exit, needFlush, needICache, timeoutMicros != 0)
		done, err := e.dispatchExit(c, ctx, cap, until)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		if e.stopped.Load() || cap.deadlineExpired {
			return nil
		}
		if until != 0 && ctx.st.pc == until {
			return nil
		}
	}
}

func (e *vmEngine) stop() {
	e.stopped.Store(true)
	if e.running.Load() {
		if c := e.activeVCPU.Load(); c != nil {
			c.kick()
		}
	}
}

func vmReport() {
	if vm.host != nil && os.Getenv("IPSWRUN_VM_STATS") != "" {
		vm.memMu.Lock()
		ramMB := vm.next * vmPageSize >> 20
		sharedKB := vm.sharedIPA.allocatedBytes() >> 10
		vm.memMu.Unlock()
		fmt.Fprintf(os.Stderr, "vm: %d exits, %d traps, %d switches, %d flushes, %d icache flushes, %d exits of no reason entered again, %d vcpus, %d MB RAM, %d KB shared IPA\n",
			vm.exits.Load(), vm.traps.Load(), vm.switches.Load(), vm.flushes.Load(), vm.icacheFlushes.Load(), vm.unknownExits.Load(), vm.vcpuCount.Load(), ramMB, sharedKB)
	}
}
