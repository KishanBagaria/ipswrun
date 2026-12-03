//go:build (darwin && arm64) || (linux && arm64)

package emulator

// Shared ARM64 hardware-virtualization engine backed by either Apple's Hypervisor.framework
// (macOS arm64) or Linux /dev/kvm (Linux arm64).
//
// Guest code runs natively at EL0 of a single process-wide VM on a dedicated pinned OS thread.
// Stage-1 page tables use the 4 KiB granule (supported by both Apple Silicon and every arm64
// Linux host), mapping each 16 KiB Darwin guest page as four contiguous 4 KiB L3 entries with
// 8-bit ASIDs in TTBR0_EL1. TTBR1_EL1 maps three 4 KiB EL1 kernel pages at the top of virtual
// memory: the exception vector table (filled with BRK traps), a helper-routine page (TLBI/IC
// flush + eret, and SIMD Q0..Q31 load/save), and a 4 KiB data page for SIMD staging.

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const (
	vmPageSize  = pageSize // 16 KiB Darwin guest page
	vmTableSize = 0x1000   // 4 KiB Stage-1 page table granule

	vmRAMBase         uint64 = 0x1_0000_0000 // 4 GiB IPA base for private RAM + page tables
	vmMaxRAMSize      uint64 = 32 << 30      // cap private RAM arena at 32 GiB
	vmSharedChunkSize uint64 = 16 << 20      // 16 MiB shared host mapping granularity

	// TTBR1_EL1 kernel virtual addresses (48-bit VA, 4 KiB granule, L0[511]→L1[511]→L2[511]).
	vmKernelCode uint64 = 0xFFFF_FFFF_FFFF_F000 // L3[511]: EL1 RO+X helper stubs
	vmKernelData uint64 = 0xFFFF_FFFF_FFFF_E000 // L3[510]: EL1 RW+XN SIMD staging buffer
	vmVectors    uint64 = 0xFFFF_FFFF_FFFF_D000 // L3[509]: EL1 RO+X exception vectors (2 KiB aligned)

	// Offsets inside vmKernelCode.
	vmStubFlush  = 0x000
	vmStubFlushI = 0x040
	vmStubLoad   = 0x080
	vmStubSave   = 0x100

	// Reserved BRK immediates used by EL1 vectors, EL1 helper stubs, and temporary until traps.
	vmTrapVector = 0x7ffe
	vmTrapStub   = 0x7ffd
	vmTrapUntil  = 0x7ffc

	vmEL1h = 0x3c5

	// Quantum used by startFor (1 ms, matching cputimers.go's look interval).
	vmQuantumMicros = 1000

	// Register cache slots per engine: x0..x30, then these.
	slotSP, slotTPIDR, slotFPCR, slotFPSR, slotTPIDRRO = 31, 32, 33, 34, 35
	slotCount                                          = 36
	slotsAll                                           = 1<<slotCount - 1
	slotsHost                                          = 1 << slotTPIDRRO // only changed by host
)

func arm64BRK(imm uint16) uint32 { return 0xD4200000 | uint32(imm)<<5 }

// vmReg identifies a core register on vmBackend.
type vmReg uint32

const (
	vmRegX0   vmReg = 0 // 0..30 = x0..x30
	vmRegPC   vmReg = 31
	vmRegFPCR vmReg = 32
	vmRegFPSR vmReg = 33
	vmRegCPSR vmReg = 34
)

// vmSysReg identifies an architectural system register on vmBackend.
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

// vmBackend is the thin platform-specific single-vCPU VM layer (Hypervisor.framework or KVM).
// Every method except kick is called on the dedicated vmWorker OS thread.
type vmBackend interface {
	ipaBits() int
	maxMemslots() uint32
	mapRegion(slot uint32, ipa uint64, host unsafe.Pointer, size uint64) error
	unmapRegion(slot uint32, ipa uint64, size uint64) error
	getReg(id vmReg) uint64
	setReg(id vmReg, v uint64)
	getSys(id vmSysReg) uint64
	setSys(id vmSysReg, v uint64)
	icacheInvalidate(ptr unsafe.Pointer, size uintptr)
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

type vmWorkItem struct {
	fn   func()
	done chan any // nil on normal return, or recovered panic value
}

var vm struct {
	once    sync.Once
	initErr error
	be      vmBackend

	work chan vmWorkItem
	tid  atomic.Uint64 // OS thread ID of the dedicated vCPU worker thread

	ram     []byte
	ramSize uint64
	next    uint64   // 16 KiB pages handed out from ram so far
	free    []uint64 // returned 16 KiB page IPAs

	asids     *asidAllocator
	sharedIPA *ipaAllocator
	slots     *memslotAllocator
	shared    map[uintptr]*vmSharedChunk

	loaded         *vmEngine
	deadlineMicros uint64
	kernelRoot     uint64
	data           []byte // 4 KiB EL1 SIMD staging page
	hostPage       uint64

	exits, traps, switches, flushes uint64
}

func vmDo(fn func()) {
	if currentThreadID() == vm.tid.Load() {
		fn()
		return
	}
	done := make(chan any, 1)
	vm.work <- vmWorkItem{fn: fn, done: done}
	if r := <-done; r != nil {
		panic(r)
	}
}

func vmSetup() error {
	vm.once.Do(func() {
		vm.work = make(chan vmWorkItem)
		started := make(chan struct{})
		go func() {
			runtime.LockOSThread()
			vm.tid.Store(currentThreadID())
			close(started)
			for item := range vm.work {
				func() {
					defer func() { item.done <- recover() }()
					item.fn()
				}()
			}
		}()
		<-started
		vmDo(func() { vm.initErr = vmInitOnThread() })
	})
	return vm.initErr
}

func vmInitOnThread() error {
	be, err := newVMBackend()
	if err != nil {
		return err
	}
	vm.be = be
	vm.hostPage = uint64(os.Getpagesize())

	mmfr0 := be.getSys(vmSysIDAA64MMFR0)
	tcr, ipaLimit, ok := stage1Config(be.ipaBits(), mmfr0, vmRAMBase)
	if !ok {
		return fmt.Errorf("virtualization: 4 KiB Stage-1 granule or %d-bit IPA space is unsupported", be.ipaBits())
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
	if err := be.mapRegion(0, vmRAMBase, unsafe.Pointer(&ram[0]), ramSize); err != nil {
		_ = syscall.Munmap(ram)
		return fmt.Errorf("virtualization: map guest RAM: %w", err)
	}

	vm.ram = ram
	vm.ramSize = ramSize
	vm.asids = newASIDAllocator()
	sharedAlign := max(uint64(vmPageSize), vm.hostPage)
	sharedBase := align(vmRAMBase+ramSize, sharedAlign)
	vm.sharedIPA = newIPAAllocator(sharedBase, ipaLimit&^(sharedAlign-1), sharedAlign)
	vm.slots = newMemslotAllocator(1, be.maxMemslots())
	vm.shared = map[uintptr]*vmSharedChunk{}

	// Kernel TTBR1_EL1 address space (4 KiB tables):
	// Allocate two 16 KiB frames (8 × 4 KiB sub-pages):
	//   chunk0: [0] L0, [1] L1, [2] L2, [3] L3
	//   chunk1: [0] code (vmKernelCode), [1] data (vmKernelData), [2] vectors (vmVectors)
	tblChunk := vmAllocPage()
	pgChunk := vmAllocPage()
	l0, l1, l2, l3 := tblChunk, tblChunk+vmTableSize, tblChunk+2*vmTableSize, tblChunk+3*vmTableSize
	code, data, vectors := pgChunk, pgChunk+vmTableSize, pgChunk+2*vmTableSize

	codeWords := make([]uint32, vmTableSize/4)
	put := func(at int, w ...uint32) { copy(codeWords[at/4:], w) }
	// Flush TLB across Inner Shareable domain (vCPU thread can migrate across host cores).
	put(vmStubFlush, 0xD508831F, 0xD5033F9F, 0xD5033FDF, 0xD69F03E0)              // tlbi vmalle1is; dsb sy; isb; eret
	put(vmStubFlushI, 0xD508831F, 0xD508711F, 0xD5033F9F, 0xD5033FDF, 0xD69F03E0) // tlbi vmalle1is; ic ialluis; dsb sy; isb; eret
	for i := range uint32(16) {
		pair := i<<16 | (2*i+1)<<10 | 2*i // [x0, #32*i], q(2i), q(2i+1)
		put(vmStubLoad+4*int(i), 0xAD400000|pair)
		put(vmStubSave+4*int(i), 0xAD000000|pair)
	}
	put(vmStubLoad+64, arm64BRK(vmTrapStub))
	put(vmStubSave+64, arm64BRK(vmTrapStub))
	codeSlice := vmTableAt(code)
	copy(codeSlice, le32(codeWords...))
	be.icacheInvalidate(unsafe.Pointer(&codeSlice[0]), vmTableSize)

	vecWords := make([]uint32, 0x800/4)
	vecTrap := arm64BRK(vmTrapVector)
	for i := range vecWords {
		vecWords[i] = vecTrap
	}
	vecSlice := vmTableAt(vectors)
	copy(vecSlice, le32(vecWords...))
	be.icacheInvalidate(unsafe.Pointer(&vecSlice[0]), vmTableSize)

	// Wire L0[511] -> L1[511] -> L2[511] -> L3[509..511].
	// Global EL1 descriptors (nG=0): AF=1<<10, SH=3<<8, AttrIndx=0, valid page=3.
	const (
		el1ROX  = 3 | 1<<7 | 3<<8 | 1<<10 | 1<<54  // AP=10 (EL1 RO), UXN=1, PXN=0
		el1RWXN = 3 | 3<<8 | 1<<10 | 1<<53 | 1<<54 // AP=00 (EL1 RW), PXN=1, UXN=1
	)
	le.PutUint64(vmTableAt(l0)[511*8:], l1|3)
	le.PutUint64(vmTableAt(l1)[511*8:], l2|3)
	le.PutUint64(vmTableAt(l2)[511*8:], l3|3)
	le.PutUint64(vmTableAt(l3)[511*8:], code|el1ROX)
	le.PutUint64(vmTableAt(l3)[510*8:], data|el1RWXN)
	le.PutUint64(vmTableAt(l3)[509*8:], vectors|el1ROX)

	vm.kernelRoot = l0
	vm.data = vmTableAt(data)

	// Configure constant EL1 system registers on the vCPU.
	be.setSys(vmSysVBAR, vmVectors)
	be.setSys(vmSysTTBR1, vm.kernelRoot)
	be.setSys(vmSysMAIR, 0xFF)
	be.setSys(vmSysTCR, tcr)
	// M|C|I|DZE|UCT|UCI|EOS|EIS|SPAN (unaligned OK, WXN=0, pointer-auth keys off).
	be.setSys(vmSysSCTLR, 0xC50838|1|1<<2|1<<12|1<<14|1<<15|1<<26)
	be.setSys(vmSysCPACR, 3<<20)
	// EL0VCTEN (matching XNU CNTKCTL_EL1_PL0VCTEN): allow EL0 reads of CNTVCT_EL0 and CNTFRQ_EL0.
	// Leave EL0PCTEN=0 (Hypervisor.framework traps CNTPCT_EL0 at EL2) and EL0VTEN/EL0PTEN=0.
	be.setSys(vmSysCNTKCTL, 1<<1)
	return nil
}

func vmPageAt(ipa uint64) []byte  { return vm.ram[ipa-vmRAMBase : ipa-vmRAMBase+vmPageSize] }
func vmTableAt(ipa uint64) []byte { return vm.ram[ipa-vmRAMBase : ipa-vmRAMBase+vmTableSize] }

// vmAllocPage allocates a zeroed 16 KiB guest page frame from the main RAM arena.
func vmAllocPage() uint64 {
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

func vmReleasePage(ipa uint64) {
	clear(vmPageAt(ipa))
	vm.free = append(vm.free, ipa)
}

func vmGetSlot(slot int) uint64 {
	switch slot {
	case slotSP:
		return vm.be.getSys(vmSysSPEL0)
	case slotTPIDR:
		return vm.be.getSys(vmSysTPIDR)
	case slotTPIDRRO:
		return vm.be.getSys(vmSysTPIDRRO)
	case slotFPCR:
		return vm.be.getReg(vmRegFPCR)
	case slotFPSR:
		return vm.be.getReg(vmRegFPSR)
	}
	return vm.be.getReg(vmReg(slot))
}

func vmSetSlot(slot int, v uint64) {
	switch slot {
	case slotSP:
		vm.be.setSys(vmSysSPEL0, v)
	case slotTPIDR:
		vm.be.setSys(vmSysTPIDR, v)
	case slotTPIDRRO:
		vm.be.setSys(vmSysTPIDRRO, v)
	case slotFPCR:
		vm.be.setReg(vmRegFPCR, v)
	case slotFPSR:
		vm.be.setReg(vmRegFPSR, v)
	default:
		vm.be.setReg(vmReg(slot), v)
	}
}

// vmRegState is the architectural register state of one guest thread.
type vmRegState struct {
	slot       [slotCount]uint64
	pc, pstate uint64
	v          [32][16]byte
}

type vmPage struct {
	mem    []byte
	ipa    uint64
	prot   uint32
	shared *vmSharedChunk
}

type vmEngine struct {
	h     hooks
	id    uint64
	asid  uint8
	ttbr0 uint64
	st    vmRegState
	// While loaded on the vCPU: which slots of st match the vCPU, and which must be written back.
	valid, dirty     uint64
	fpValid, fpDirty bool
	root             uint64
	tablePages       []uint64 // 16 KiB backing frames for 4 KiB page tables
	freeTables       []uint64 // unused 4 KiB sub-pages carved from tablePages
	pages            map[uint64]*vmPage
	flush, icache    bool
	stopped, running atomic.Bool
	contexts         map[uintptr]*vmRegState
	lastContext      uintptr
}

func newVMEngine(h hooks) (engine, error) {
	if err := vmSetup(); err != nil {
		return nil, err
	}
	var e *vmEngine
	vmDo(func() {
		id, asid := vm.asids.allocate()
		e = &vmEngine{
			h:        h,
			id:       id,
			asid:     asid,
			valid:    slotsAll,
			fpValid:  true,
			pages:    map[uint64]*vmPage{},
			contexts: map[uintptr]*vmRegState{},
		}
		e.root = e.allocTable()
		e.ttbr0 = e.root | uint64(asid)<<48
	})
	return e, nil
}

func (e *vmEngine) nativeMMU() bool { return true }

func (e *vmEngine) allocTable() uint64 {
	if n := len(e.freeTables); n > 0 {
		t := e.freeTables[n-1]
		e.freeTables = e.freeTables[:n-1]
		return t
	}
	chunk := vmAllocPage()
	e.tablePages = append(e.tablePages, chunk)
	e.freeTables = append(e.freeTables, chunk+3*vmTableSize, chunk+2*vmTableSize, chunk+vmTableSize)
	return chunk
}

func (e *vmEngine) releaseSharedPage(pg *vmPage) {
	chunk := pg.shared
	if chunk == nil {
		return
	}
	chunk.refs--
	if chunk.refs <= 0 {
		if err := vm.be.unmapRegion(chunk.slot, chunk.ipa, chunk.size); err != nil {
			stopf("virtualization mem_unmap shared %#x+%#x: %v", chunk.ipa, chunk.size, err)
		}
		vm.sharedIPA.release(chunk.ipa, chunk.size)
		vm.slots.release(chunk.slot)
		delete(vm.shared, chunk.host)
	}
}

func (e *vmEngine) close() {
	vmDo(func() {
		if e.pages == nil {
			return
		}
		if vm.loaded == e {
			vm.loaded = nil
		}
		for _, pg := range e.pages {
			if pg.shared != nil {
				e.releaseSharedPage(pg)
			} else {
				vmReleasePage(pg.ipa)
			}
		}
		for _, chunk := range e.tablePages {
			vmReleasePage(chunk)
		}
		vm.asids.release(e.asid)
		e.pages, e.tablePages, e.freeTables = nil, nil, nil
	})
}

// ---- registers ----

func (e *vmEngine) get(slot int) uint64 {
	if bit := uint64(1) << slot; vm.loaded == e && e.valid&bit == 0 {
		e.st.slot[slot] = vmGetSlot(slot)
		e.valid |= bit
	}
	return e.st.slot[slot]
}

func (e *vmEngine) set(slot int, v uint64) {
	e.st.slot[slot] = v
	e.valid |= 1 << slot
	e.dirty |= 1 << slot
}

// routine runs an EL1 helper routine in vmKernelCode that takes vmKernelData in x0 and ends in brk #vmTrapStub.
func (e *vmEngine) routine(at uint64) {
	x0 := e.get(0)
	vm.be.setReg(vmRegX0, vmKernelData)
	for {
		vm.be.setReg(vmRegPC, vmKernelCode+at)
		vm.be.setReg(vmRegCPSR, vmEL1h)
		exit, err := vm.be.run(false)
		if err != nil {
			stopf("virtualization: helper routine at %#x failed: %v", at, err)
		}
		vm.exits++
		if exit.kind == vmExitInterrupted {
			continue
		}
		if exit.kind != vmExitDebug || exit.syndrome>>26 != 0x3C || exit.syndrome&0xFFFF != vmTrapStub {
			stopf("virtualization: helper routine at %#x left with kind %d syndrome %#x at %#x", at, exit.kind, exit.syndrome, vm.be.getReg(vmRegPC))
		}
		break
	}
	vm.be.setReg(vmRegX0, x0)
}

func (e *vmEngine) vectors() {
	if vm.loaded == e && !e.fpValid {
		e.routine(vmStubSave)
		for i := range e.st.v {
			copy(e.st.v[i][:], vm.data[16*i:])
		}
		e.fpValid = true
	}
}

func (e *vmEngine) sync() {
	for slot := range slotCount {
		e.get(slot)
	}
	e.vectors()
}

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

func (e *vmEngine) reg(id int) (v uint64) {
	vmDo(func() { v = e.st.reg(id, e.get) })
	return v
}

func (e *vmEngine) setReg(id int, v uint64) {
	vmDo(func() { e.st.setReg(id, v, e.set) })
}

func (e *vmEngine) regBytes(id int, v []byte) {
	vmDo(func() {
		e.vectors()
		copy(v, e.st.v[id-regV0][:])
	})
}

func (e *vmEngine) setRegBytes(id int, v []byte) {
	vmDo(func() {
		e.vectors()
		copy(e.st.v[id-regV0][:], v)
		e.fpDirty = true
	})
}

func (e *vmEngine) newContext() (ctx uintptr) {
	vmDo(func() {
		e.lastContext++
		e.contexts[e.lastContext] = &vmRegState{}
		ctx = e.lastContext
	})
	return ctx
}

func (e *vmEngine) save(context uintptr) {
	vmDo(func() {
		e.sync()
		*e.contexts[context] = e.st
	})
}

func (e *vmEngine) restore(context uintptr) {
	vmDo(func() {
		e.st = *e.contexts[context]
		e.valid, e.dirty, e.fpValid, e.fpDirty = slotsAll, slotsAll, true, true
	})
}

func (e *vmEngine) freeContext(context uintptr) {
	vmDo(func() { delete(e.contexts, context) })
}

func (e *vmEngine) contextReg(context uintptr, id int) (v uint64) {
	vmDo(func() {
		st := e.contexts[context]
		v = st.reg(id, func(slot int) uint64 { return st.slot[slot] })
	})
	return v
}

func (e *vmEngine) setContextReg(context uintptr, id int, v uint64) {
	vmDo(func() {
		st := e.contexts[context]
		st.setReg(id, v, func(slot int, val uint64) { st.slot[slot] = val })
	})
}

func (e *vmEngine) contextRegBytes(context uintptr, id int, v []byte) {
	vmDo(func() { copy(v, e.contexts[context].v[id-regV0][:]) })
}

func (e *vmEngine) setContextRegBytes(context uintptr, id int, v []byte) {
	vmDo(func() { copy(e.contexts[context].v[id-regV0][:], v) })
}

func (e *vmEngine) setCPReg(crn, crm, op0, op1, op2 uint32, v uint64) {
	stopf("virtualization: system register %d %d %d %d %d", op0, op1, crn, crm, op2)
}

// ---- memory (4-level 4 KiB Stage-1 page tables) ----

// l3Table returns the L3 page table slice (512 × 8 bytes) covering the 16 KiB guest page vpn.
func (e *vmEngine) l3Table(vpn uint64, create bool) []byte {
	va := vpn * vmPageSize
	table := e.root
	for _, idx := range [3]uint64{(va >> 39) & 0x1FF, (va >> 30) & 0x1FF, (va >> 21) & 0x1FF} {
		at := vmTableAt(table)[idx*8:]
		next := le.Uint64(at)
		if next&1 == 0 {
			if !create {
				return nil
			}
			next = e.allocTable() | 3
			le.PutUint64(at, next)
		}
		table = next &^ 0xFFF
	}
	return vmTableAt(table)
}

// point writes the 4 contiguous 4 KiB L3 leaf descriptors for the 16 KiB guest page vpn.
// PROT_NONE (prot == 0) is marked invalid so all accesses fault; execute-only (prot == 4) uses
// AP[2:1]=00 with UXN=0 so EL0 instruction fetch succeeds while EL0 data reads/writes fault.
func (e *vmEngine) point(vpn uint64, pg *vmPage) {
	l3 := e.l3Table(vpn, pg != nil)
	if l3 == nil {
		return
	}
	va := vpn * vmPageSize
	baseIdx := (va >> 12) & 0x1FF // always a multiple of 4 since vmPageSize == 16 KiB
	var baseBits uint64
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
	for k := range uint64(vmPageSize / vmTableSize) {
		var desc uint64
		if baseBits != 0 {
			desc = (pg.ipa + k*vmTableSize) | baseBits
		}
		le.PutUint64(l3[(baseIdx+k)*8:], desc)
	}
}

func vmPages(addr, size uint64, what string) (first, count uint64) {
	if addr%vmPageSize != 0 || size%vmPageSize != 0 || addr+size > 1<<47 {
		stopf("virtualization %s %#x+%#x: not whole pages of the address space", what, addr, size)
	}
	return addr / vmPageSize, size / vmPageSize
}

func (e *vmEngine) memMap(addr, size uint64, prot uint32) {
	vmDo(func() {
		first, count := vmPages(addr, size, "mem_map")
		for vpn := first; vpn < first+count; vpn++ {
			if e.pages[vpn] != nil {
				stopf("virtualization mem_map %#x+%#x: %#x is mapped", addr, size, vpn*vmPageSize)
			}
			ipa := vmAllocPage()
			pg := &vmPage{mem: vmPageAt(ipa), ipa: ipa, prot: prot}
			e.pages[vpn] = pg
			e.point(vpn, pg)
		}
	})
}

func (e *vmEngine) memMapHost(addr uint64, backing []byte, off, size uint64, prot uint32) {
	vmDo(func() {
		first, count := vmPages(addr, size, "mem_map_ptr")
		if len(backing) == 0 || off%vmPageSize != 0 || off+size > uint64(len(backing)) {
			stopf("virtualization mem_map_ptr %#x: invalid backing slice off=%#x size=%#x len=%#x", addr, off, size, len(backing))
		}
		base := uintptr(unsafe.Pointer(&backing[0]))
		if uint64(base)%vm.hostPage != 0 {
			stopf("virtualization mem_map_ptr %#x: host backing at %#x is not page aligned", addr, base)
		}
		chunkSize := max(vmSharedChunkSize, vm.hostPage)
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
				if err := vm.be.mapRegion(slot, ipa, unsafe.Pointer(&backing[chunkOff]), chunkLen); err != nil {
					vm.sharedIPA.release(ipa, chunkLen)
					vm.slots.release(slot)
					stopf("virtualization mem_map_ptr: %v", err)
				}
				chunk = &vmSharedChunk{host: chunkHost, ipa: ipa, size: chunkLen, slot: slot}
				vm.shared[chunkHost] = chunk
			}
			if e.pages[first+i] != nil {
				stopf("virtualization mem_map_ptr %#x: %#x is mapped", addr, (first+i)*vmPageSize)
			}
			chunk.refs++
			pg := &vmPage{
				mem:    backing[pageOff : pageOff+vmPageSize],
				ipa:    chunk.ipa + (pageOff - chunkOff),
				prot:   prot,
				shared: chunk,
			}
			e.pages[first+i] = pg
			e.point(first+i, pg)
		}
	})
}

func (e *vmEngine) memProtect(addr, size uint64, prot uint32) {
	vmDo(func() {
		first, count := vmPages(addr, size, "mem_protect")
		for vpn := first; vpn < first+count; vpn++ {
			pg := e.pages[vpn]
			if pg == nil {
				stopf("virtualization mem_protect %#x+%#x: %#x is not mapped", addr, size, vpn*vmPageSize)
			}
			pg.prot = prot
			e.point(vpn, pg)
			if prot&4 != 0 {
				vm.be.icacheInvalidate(unsafe.Pointer(&pg.mem[0]), vmPageSize)
			}
		}
		e.flush = true
		e.icache = e.icache || prot&4 != 0
	})
}

func (e *vmEngine) forgetTranslations() {
	vmDo(func() { e.flush = true })
}

func (e *vmEngine) forgetCode() {}

func (e *vmEngine) memUnmap(addr, size uint64) {
	vmDo(func() {
		first, count := vmPages(addr, size, "mem_unmap")
		for vpn := first; vpn < first+count; vpn++ {
			pg := e.pages[vpn]
			if pg == nil {
				stopf("virtualization mem_unmap %#x+%#x: %#x is not mapped", addr, size, vpn*vmPageSize)
			}
			e.point(vpn, nil)
			if pg.shared != nil {
				e.releaseSharedPage(pg)
			} else {
				vmReleasePage(pg.ipa)
			}
			delete(e.pages, vpn)
		}
		e.flush = true
	})
}

func (e *vmEngine) memRead(addr uint64, n int) ([]byte, error) {
	out := make([]byte, n)
	return out, e.memReadInto(addr, out)
}

func (e *vmEngine) memReadInto(addr uint64, out []byte) (err error) {
	vmDo(func() {
		cur, dst := addr, out
		for len(dst) > 0 {
			pg := e.pages[cur/vmPageSize]
			if pg == nil {
				err = errors.New("read of unmapped memory")
				return
			}
			n := copy(dst, pg.mem[cur%vmPageSize:])
			cur, dst = cur+uint64(n), dst[n:]
		}
	})
	return err
}

func (e *vmEngine) memWrite(addr uint64, data []byte) {
	vmDo(func() {
		at, src := addr, data
		for len(src) > 0 {
			pg := e.pages[at/vmPageSize]
			if pg == nil {
				stopf("virtualization mem_write %#x+%#x: %#x is not mapped", addr, len(data), at)
			}
			off := at % vmPageSize
			n := copy(pg.mem[off:], src)
			if pg.prot&4 != 0 {
				vm.be.icacheInvalidate(unsafe.Pointer(&pg.mem[off]), uintptr(n))
				e.icache = true
			}
			at, src = at+uint64(n), src[n:]
		}
	})
}

// ---- running ----

func (e *vmEngine) load() {
	if vm.loaded == e {
		return
	}
	if old := vm.loaded; old != nil {
		old.sync()
		vm.switches++
	}
	vm.loaded = e
	e.valid, e.dirty, e.fpValid, e.fpDirty = slotsAll, slotsAll, true, true
	vm.be.setSys(vmSysTTBR0, e.ttbr0)
	if vm.asids.needsFlush(e.asid, e.id) {
		e.flush = true
		vm.asids.markOwner(e.asid, e.id)
	}
}

func (e *vmEngine) enter() {
	if e.fpDirty {
		for i := range e.st.v {
			copy(vm.data[16*i:], e.st.v[i][:])
		}
		e.routine(vmStubLoad)
		e.fpDirty, e.fpValid = false, true
	}
	for slot := 0; e.dirty != 0; slot++ {
		if bit := uint64(1) << slot; e.dirty&bit != 0 {
			vmSetSlot(slot, e.st.slot[slot])
			e.dirty &^= bit
		}
	}
	if !e.flush && !e.icache {
		vm.be.setReg(vmRegPC, e.st.pc)
		vm.be.setReg(vmRegCPSR, e.st.pstate)
		return
	}
	// Transition through EL1 to flush TLB (and optionally icache) before returning to EL0.
	vm.flushes++
	vm.be.setSys(vmSysELR, e.st.pc)
	vm.be.setSys(vmSysSPSR, e.st.pstate)
	vm.be.setReg(vmRegCPSR, vmEL1h)
	if e.icache {
		vm.be.setReg(vmRegPC, vmKernelCode+vmStubFlushI)
	} else {
		vm.be.setReg(vmRegPC, vmKernelCode+vmStubFlush)
	}
}

type vmError string

func (e vmError) Error() string { return string(e) }

func (e *vmEngine) start(begin, until, timeoutMicros uint64) (err error) {
	vmDo(func() { err = e.runOnThread(begin, until, timeoutMicros) })
	return err
}

func (e *vmEngine) startFor(begin, count uint64) (err error) {
	// Native CPUs use a 1 ms hardware timer quantum instead of slow software instruction counting.
	vmDo(func() { err = e.runOnThread(begin, 0, vmQuantumMicros) })
	return err
}

func (e *vmEngine) runOnThread(begin, until, timeoutMicros uint64) error {
	e.load()
	e.st.pc = begin
	e.stopped.Store(false)
	if until != 0 && begin == until {
		return nil
	}

	// If a stop PC was requested (used by unit tests), temporarily patch a BRK trap at until.
	if until != 0 {
		u := until & tbiMask
		if pg := e.pages[u/vmPageSize]; pg != nil && u%vmPageSize+4 <= vmPageSize {
			off := u % vmPageSize
			saved := le.Uint32(pg.mem[off:])
			le.PutUint32(pg.mem[off:], arm64BRK(vmTrapUntil))
			vm.be.icacheInvalidate(unsafe.Pointer(&pg.mem[off]), 4)
			e.icache = true
			defer func() {
				le.PutUint32(pg.mem[off:], saved)
				vm.be.icacheInvalidate(unsafe.Pointer(&pg.mem[off]), 4)
				e.icache = true
			}()
		}
	}

	prevDeadline := vm.deadlineMicros
	if timeoutMicros != prevDeadline {
		vm.be.setDeadline(timeoutMicros)
		vm.deadlineMicros = timeoutMicros
		defer func() {
			vm.be.setDeadline(prevDeadline)
			vm.deadlineMicros = prevDeadline
		}()
	}

	for {
		if until != 0 && e.st.pc == until {
			return nil
		}
		e.load()
		e.enter()
		needFlush, needICache := e.flush, e.icache
		e.flush, e.icache = false, false

		e.running.Store(true)
		if e.stopped.Load() {
			e.running.Store(false)
			e.flush, e.icache = needFlush, needICache
			return nil
		}
		exit, err := vm.be.run(true)
		e.running.Store(false)
		if err != nil {
			return err
		}
		vm.exits++

		e.valid, e.fpValid = e.valid&slotsHost, false
		cpsr := vm.be.getReg(vmRegCPSR)
		user := cpsr&0xF == 0

		switch exit.kind {
		case vmExitInterrupted:
			if pc := vm.be.getReg(vmRegPC); user {
				e.st.pc, e.st.pstate = pc, cpsr
			} else if pc >= vmKernelCode {
				// Interrupted inside EL1 flush stub before eret: retry flush on next entry.
				e.flush, e.icache = needFlush, needICache
			} else if pc == vmVectors+0x400 {
				// Interrupted right on entry to EL1 synchronous vector before executing BRK.
				if err := e.trap(); err != nil {
					return err
				}
			}
			if e.stopped.Load() || (timeoutMicros != 0 && vm.be.deadlineExpired()) {
				return nil
			}
			continue

		case vmExitDebug:
			ec := (exit.syndrome >> 26) & 0x3F
			imm := exit.syndrome & 0xFFFF
			pc := vm.be.getReg(vmRegPC)
			switch {
			case ec == 0x3C && !user && pc == vmVectors+0x400 && imm == vmTrapVector:
				if err := e.trap(); err != nil {
					return err
				}
			case ec == 0x3C && user:
				e.st.pc, e.st.pstate = pc, cpsr
				if until != 0 && pc == until && imm == vmTrapUntil {
					return nil
				}
				e.h.interrupt(7)
			default:
				return vmError(fmt.Sprintf("virtualization debug exit: syndrome %#x at pc %#x cpsr %#x", exit.syndrome, pc, cpsr))
			}

		case vmExitWFI:
			e.st.pc, e.st.pstate = vm.be.getReg(vmRegPC)+4, cpsr
			runtime.Gosched()

		case vmExitSysReg:
			if !user {
				return vmError(fmt.Sprintf("virtualization sysreg exit: syndrome %#x at pc %#x cpsr %#x", exit.syndrome, vm.be.getReg(vmRegPC), cpsr))
			}
			vm.traps++
			e.st.pc, e.st.pstate = vm.be.getReg(vmRegPC), cpsr
			e.h.interrupt(1)

		default:
			return vmError(fmt.Sprintf("virtualization exit: kind %d syndrome %#x pc %#x cpsr %#x detail %#x",
				exit.kind, exit.syndrome, vm.be.getReg(vmRegPC), cpsr, exit.detail))
		}

		if e.stopped.Load() || (timeoutMicros != 0 && vm.be.deadlineExpired()) {
			return nil
		}
		if until != 0 && e.st.pc == until {
			return nil
		}
	}
}

// trap handles an EL0 synchronous exception caught at vmVectors+0x400.
func (e *vmEngine) trap() error {
	vm.traps++
	e.st.pc, e.st.pstate = vm.be.getSys(vmSysELR), vm.be.getSys(vmSysSPSR)
	esr := vm.be.getSys(vmSysESR)
	if e.st.pstate&0xF != 0 {
		stopf("virtualization: exception at EL1, syndrome %#x at %#x address %#x", esr, e.st.pc, vm.be.getSys(vmSysFAR))
	}
	switch class := esr >> 26; class {
	case 0x15: // svc
		e.h.interrupt(2)
	case 0x3C: // brk (if routed via EL1)
		e.h.interrupt(7)
	case 0x00, 0x07, 0x18, 0x19, 0x1D, 0x3F: // UNDEF, FP/ASIMD, trapped MRS/MSR, SVE, PAC, AMX
		e.h.interrupt(1)
	case 0x20, 0x24: // instruction / data abort from lower EL
		far := vm.be.getSys(vmSysFAR)
		kind := int32(23) // read
		if class == 0x20 {
			kind = 24 // fetch
		} else if esr>>6&1 == 1 {
			kind = 22 // write
		}
		pg := e.pages[far&tbiMask/vmPageSize]
		switch status := esr & 0x3F; {
		case status>>2 <= 2 && pg == nil: // translation fault on unmapped page
			if !e.h.unmapped(far, 1) {
				return vmError("unmapped memory")
			}
		case status>>2 <= 2 && pg.prot != 0:
			stopf("virtualization: translation fault %#x at %#x, which is mapped with prot %#x", esr, far, pg.prot)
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

func (e *vmEngine) stop() {
	e.stopped.Store(true)
	if e.running.Load() {
		vm.be.kick()
	}
}

func vmReport() {
	if vm.be != nil && os.Getenv("IPSWRUN_VM_STATS") != "" {
		fmt.Fprintf(os.Stderr, "vm: %d exits, %d traps, %d switches, %d flushes, %d MB RAM, %d KB shared IPA\n",
			vm.exits, vm.traps, vm.switches, vm.flushes, vm.next*vmPageSize>>20, vm.sharedIPA.allocatedBytes()>>10)
	}
}
