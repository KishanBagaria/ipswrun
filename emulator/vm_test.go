//go:build (darwin && arm64) || (linux && arm64)

package emulator

import (
	"bytes"
	"syscall"
	"testing"
	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func requireNative(t *testing.T) Backend {
	t.Helper()
	b := NativeBackend()
	if b == "" {
		t.Skip("no native backend on this host")
	}
	if err := vmSetup(); err != nil {
		t.Skipf("native backend %s unavailable: %v", b, err)
	}
	return b
}

func newNativeProcess(t *testing.T) *Process {
	t.Helper()
	backend := requireNative(t)
	exe := t.TempDir() + "/guest"
	var p *Process
	var err error
	m, err := NewMachine(Config{
		Backend: backend,
		Cache:   &dyldcache.Cache{},
		Home:    t.TempDir(),
		Dyld:    le32(0xFEEDFACF, cpuARM64, 0, 0, 0, 0, 0, 0),
		OS:      map[string]string{"build": "24G90", "version": "15.6.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err = m.newProcess(exe, []byte("not run"), GuestExe)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	p.m.deadline = p.m.clock.now().Add(time.Minute)
	p.uc.memMap(codeAddr, pageSize, protAll)
	p.uc.memMap(dataAddr, pageSize, protAll)
	p.mapped[codeAddr/pageSize] = untrackedPage
	p.mapped[dataAddr/pageSize] = untrackedPage
	p.addRegion(&region{start: codeAddr, end: codeAddr + pageSize, name: "code"})
	p.addRegion(&region{start: dataAddr, end: dataAddr + pageSize, name: "data"})
	return p
}

func TestNativeBasicSyscallsAndUntil(t *testing.T) {
	p := newNativeProcess(t)
	// Execute mov x0, #42; add x0, x0, #7; stopping at until.
	code := le32(0xD2800540, 0x91001C00)
	p.write(codeAddr, code)
	if err := p.uc.start(codeAddr, codeAddr+uint64(len(code)), 5_000_000); err != nil {
		t.Fatalf("start: %v", err)
	}
	if got := p.x(0); got != 49 {
		t.Errorf("x0 = %d, want 49", got)
	}
	if got := p.uc.reg(regPC); got != codeAddr+8 {
		t.Errorf("pc = %#x, want %#x", got, codeAddr+8)
	}
	// Verify svc #0x80 (getpid) works identically via p.trap().
	x0, carry, stopped := p.trap(number(t, "getpid"))
	if stopped != "" || carry || x0 != guestPID {
		t.Errorf("getpid: x0=%d carry=%v stopped=%q", x0, carry, stopped)
	}
}

func TestNativeBreakpointsAndProtectionFaults(t *testing.T) {
	p := newNativeProcess(t)
	// EL0 brk #0 should raise SIGTRAP via interrupt(7).
	p.write(codeAddr, le32(0xD4200000))
	p.fault, p.guestFault = "", nil
	_ = p.uc.start(codeAddr, codeAddr+4, 1_000_000)
	if p.guestFault == nil || p.guestFault.sig != sigTrap || p.guestFault.esr != 0xf2000000 {
		t.Errorf("brk #0: guestFault=%+v fault=%q", p.guestFault, p.fault)
	}

	// Write to read-only page should trigger a write protection fault -> SIGBUS.
	p.uc.memProtect(dataAddr, pageSize, 1) // R--
	p.setX(0, dataAddr)
	p.setX(1, 0x1234)
	p.write(codeAddr, le32(0xF9000001)) // str x1, [x0]
	p.fault, p.guestFault = "", nil
	err := p.uc.start(codeAddr, codeAddr+4, 1_000_000)
	if err == nil || p.guestFault == nil || p.guestFault.sig != sigBus || p.guestFault.esr != 0x9200004f {
		t.Errorf("write to RO page: err=%v guestFault=%+v fault=%q", err, p.guestFault, p.fault)
	}

	// Execute from non-executable page should trigger a fetch protection fault -> SIGBUS.
	p.uc.memProtect(dataAddr, pageSize, 3) // RW-
	p.write(dataAddr, le32(0xD503201F))    // nop
	p.fault, p.guestFault = "", nil
	err = p.uc.start(dataAddr, dataAddr+4, 1_000_000)
	if err == nil || p.guestFault == nil || p.guestFault.sig != sigBus || p.guestFault.esr != 0x8200000f {
		t.Errorf("exec from NX page: err=%v guestFault=%+v fault=%q", err, p.guestFault, p.fault)
	}

	// Execute-only page (--X) should execute code cleanly and fault on data read.
	p.uc.memProtect(dataAddr, pageSize, 4) // --X
	p.fault, p.guestFault = "", nil
	if err := p.uc.start(dataAddr, dataAddr+4, 1_000_000); err != nil {
		t.Errorf("exec from --X page failed: %v", err)
	}
	p.setX(0, dataAddr)
	p.write(codeAddr, le32(0xF9400001)) // ldr x1, [x0]
	p.fault, p.guestFault = "", nil
	err = p.uc.start(codeAddr, codeAddr+4, 1_000_000)
	if err == nil || p.guestFault == nil || p.guestFault.sig != sigBus {
		t.Errorf("read from --X page: err=%v guestFault=%+v fault=%q", err, p.guestFault, p.fault)
	}
}

func TestNativeDeadlineAndStartForPreemption(t *testing.T) {
	p := newNativeProcess(t)
	// Infinite loop: b .
	p.write(codeAddr, le32(0x14000000))
	t0 := time.Now()
	if err := p.uc.start(codeAddr, 0, 15_000); err != nil {
		t.Fatalf("start with 15ms timeout: %v", err)
	}
	elapsed := time.Since(t0)
	if elapsed < 5*time.Millisecond || elapsed > 500*time.Millisecond {
		t.Errorf("15ms timeout took %v", elapsed)
	}
	// startFor should exit after ~1 ms hardware timer quantum.
	t0 = time.Now()
	if err := p.uc.startFor(codeAddr, quantum); err != nil {
		t.Fatalf("startFor: %v", err)
	}
	if elapsed := time.Since(t0); elapsed > 200*time.Millisecond {
		t.Errorf("startFor quantum took %v", elapsed)
	}
}

func TestNativeSIMDAndMultiEngineASID(t *testing.T) {
	p1 := newNativeProcess(t)
	p2 := newNativeProcess(t)

	// Set distinct SIMD values in p1 and p2 and switch between them.
	v1 := append(le64(0x1122334455667788), le64(0x99aabbccddeeff00)...)
	v2 := append(le64(0xdeadbeefcafebabe), le64(0x0123456789abcdef)...)
	p1.uc.setRegBytes(regV0, v1)
	p2.uc.setRegBytes(regV0, v2)
	p1.write(codeAddr, le32(0xD503201F)) // nop
	p2.write(codeAddr, le32(0xD503201F)) // nop
	p1.write(dataAddr, le64(0xAAAA))
	p2.write(dataAddr, le64(0xBBBB))
	// Both read [dataAddr] into x0 to confirm separate address spaces (distinct ASIDs).
	p1.setX(1, dataAddr)
	p2.setX(1, dataAddr)
	p1.write(codeAddr, le32(0xF9400020)) // ldr x0, [x1]
	p2.write(codeAddr, le32(0xF9400020)) // ldr x0, [x1]
	if err := p1.uc.start(codeAddr, codeAddr+4, 1_000_000); err != nil {
		t.Fatal(err)
	}
	if err := p2.uc.start(codeAddr, codeAddr+4, 1_000_000); err != nil {
		t.Fatal(err)
	}
	if p1.x(0) != 0xAAAA || p2.x(0) != 0xBBBB {
		t.Errorf("ASID isolation failed: p1.x0=%#x p2.x0=%#x", p1.x(0), p2.x(0))
	}
	got1, got2 := make([]byte, 16), make([]byte, 16)
	p1.uc.regBytes(regV0, got1)
	p2.uc.regBytes(regV0, got2)
	if !bytes.Equal(got1, v1) || !bytes.Equal(got2, v2) {
		t.Errorf("SIMD state corrupted across switch: got1=%x got2=%x", got1, got2)
	}
}

func TestNativeSharedMemoryReclaim(t *testing.T) {
	requireNative(t)
	var before uint64
	vmDo(func() { before = vm.sharedIPA.allocatedBytes() })

	p1 := newNativeProcess(t)
	p2 := newNativeProcess(t)
	mem, err := syscall.Mmap(-1, 0, pageSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Munmap(mem)

	const sharedVA = dataAddr + 0x10000
	p1.uc.memMapHost(sharedVA, mem, 0, pageSize, protAll)
	p2.uc.memMapHost(sharedVA, mem, 0, pageSize, protAll)

	// p1 writes 0xCAFEBABE via guest store; p2 reads it back via guest load.
	p1.setX(0, sharedVA)
	p1.setX(1, 0xCAFEBABE)
	p1.write(codeAddr, le32(0xF9000001)) // str x1, [x0]
	if err := p1.uc.start(codeAddr, codeAddr+4, 1_000_000); err != nil {
		t.Fatal(err)
	}
	p2.setX(0, sharedVA)
	p2.write(codeAddr, le32(0xF9400001)) // ldr x1, [x0]
	if err := p2.uc.start(codeAddr, codeAddr+4, 1_000_000); err != nil {
		t.Fatal(err)
	}
	if got := p2.x(1); got != 0xCAFEBABE {
		t.Errorf("shared write not visible to p2: got %#x", got)
	}

	// Unmap from both engines and verify the shared IPA chunk is unmapped and reclaimed.
	p1.uc.memUnmap(sharedVA, pageSize)
	p2.uc.memUnmap(sharedVA, pageSize)
	var after uint64
	vmDo(func() { after = vm.sharedIPA.allocatedBytes() })
	if after != before {
		t.Errorf("shared IPA leaked: before=%d after=%d", before, after)
	}
}

// Two spaces that point at one frame read the same; a page made writable, or written by the
// host, gets its own frame first, and the other still reads what it did; the frame is freed when
// the last lets go.
func TestNativeCommonFrames(t *testing.T) {
	p1 := newNativeProcess(t)
	p2 := newNativeProcess(t)
	const va = dataAddr + 0x10000
	data := make([]byte, pageSize)
	copy(data, le64(0x1111))
	ipa := vmNewFrame(data)
	p1.uc.(*vmEngine).memMapFrames(va, []uint64{ipa}, 1) // read-only
	p2.uc.(*vmEngine).memMapFrames(va, []uint64{ipa}, 1)
	vmReleaseFrame(ipa) // the two spaces hold it now

	load := func(p *Process) uint64 {
		t.Helper()
		p.setX(0, va)
		p.write(codeAddr, le32(0xF9400001)) // ldr x1, [x0]
		if err := p.uc.start(codeAddr, codeAddr+4, 1_000_000); err != nil {
			t.Fatal(err)
		}
		return p.x(1)
	}
	if a, b := load(p1), load(p2); a != 0x1111 || b != 0x1111 {
		t.Fatalf("shared frame: p1 %#x p2 %#x, want 0x1111", a, b)
	}

	// Made writable and written by the guest: p1's own.
	p1.uc.memProtect(va, pageSize, protAll)
	p1.setX(0, va)
	p1.setX(1, 0x2222)
	p1.write(codeAddr, le32(0xF9000001)) // str x1, [x0]
	if err := p1.uc.start(codeAddr, codeAddr+4, 1_000_000); err != nil {
		t.Fatal(err)
	}
	if a, b := load(p1), load(p2); a != 0x2222 || b != 0x1111 {
		t.Fatalf("after p1 wrote: p1 %#x p2 %#x, want 0x2222 and 0x1111", a, b)
	}

	// Written by the host while read-only: p2's own.
	p2.uc.memWrite(va, le64(0x3333))
	if b := load(p2); b != 0x3333 {
		t.Fatalf("after the host wrote p2's page: %#x, want 0x3333", b)
	}
	vm.memMu.Lock()
	_, held := vm.frames[ipa]
	vm.memMu.Unlock()
	if held {
		t.Errorf("frame %#x still held after both spaces have their own", ipa)
	}
}

type testVMHooks struct {
	onInterrupt func(uint32)
}

func (h testVMHooks) interrupt(n uint32) {
	if h.onInterrupt != nil {
		h.onInterrupt(n)
	}
}
func (testVMHooks) unmapped(uint64, int, memoryAbort) bool  { return false }
func (testVMHooks) protected(uint64, int, memoryAbort) bool { return false }
func (testVMHooks) invalid() bool                           { return false }

func TestNativeRoutineAfterExpiredDeadline(t *testing.T) {
	requireNative(t)
	var called bool
	var e engine
	var err error
	e, err = newVMEngine(testVMHooks{
		onInterrupt: func(n uint32) {
			called = true
			// Wait past the 1ms deadline, then invoke an EL1 SIMD helper routine while deadline is still armed.
			time.Sleep(5 * time.Millisecond)
			got := make([]byte, 16)
			e.regBytes(regV0, got)
			e.stop()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	e.memMap(codeAddr, pageSize, protAll)
	e.memWrite(codeAddr, le32(0xD4001001)) // svc #0x80
	if err := e.start(codeAddr, 0, 1_000); err != nil {
		t.Fatalf("start: %v", err)
	}
	if !called {
		t.Fatal("interrupt hook did not run")
	}
}

func TestNativeCounterEL0Access(t *testing.T) {
	p := newNativeProcess(t)
	// Read CNTVCT_EL0 (x0) and CNTFRQ_EL0 (x1), then sleep and read CNTVCT_EL0 into x8.
	const (
		mrsX0CNTVCT  = 0xD53BE040
		mrsX1CNTFRQ  = 0xD53BE001
		mrsX8CNTVCT  = 0xD53BE048
		mrsX3CNTVCTL = 0xD53BE323
		isb          = 0xD5033FDF
	)
	code := le32(mrsX0CNTVCT, mrsX1CNTFRQ)
	p.write(codeAddr, code)
	if err := p.uc.start(codeAddr, codeAddr+uint64(len(code)), 1_000_000); err != nil {
		t.Fatalf("counter reads failed: %v (fault=%q)", err, p.fault)
	}
	t0 := p.x(0)
	freq := p.x(1)
	if freq == 0 {
		t.Errorf("CNTFRQ_EL0 = 0, want non-zero frequency")
	}

	// Sleep briefly and read CNTVCT_EL0 into x8 (the exact instruction JSC executes).
	time.Sleep(2 * time.Millisecond)
	code2 := le32(isb, mrsX8CNTVCT)
	p.write(codeAddr, code2)
	if err := p.uc.start(codeAddr, codeAddr+uint64(len(code2)), 1_000_000); err != nil {
		t.Fatalf("second CNTVCT_EL0 read failed: %v (fault=%q)", err, p.fault)
	}
	t1 := p.x(8)
	if t1 <= t0 {
		t.Errorf("CNTVCT_EL0 did not advance monotonically: t0=%d t1=%d", t0, t1)
	}

	// EL0 access to CNTV_CTL_EL0 must remain trapped (EL0VTEN=0, matching native macOS).
	p.write(codeAddr, le32(mrsX3CNTVCTL))
	p.fault, p.guestFault = "", nil
	_ = p.uc.start(codeAddr, codeAddr+4, 1_000_000)
	if p.fault == "" {
		t.Errorf("MRS CNTV_CTL_EL0 unexpectedly succeeded at EL0")
	}
}

func TestNativeSysRegTrapRoutesToInterrupt(t *testing.T) {
	requireNative(t)
	var gotNum uint32
	var gotPC uint64
	var e engine
	var err error
	e, err = newVMEngine(testVMHooks{
		onInterrupt: func(n uint32) {
			gotNum = n
			gotPC = e.reg(regPC)
			e.setReg(regX0, 0x12345678)
			e.setReg(regPC, gotPC+4)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	e.memMap(codeAddr, pageSize, protAll)
	// MRS X0, S3_4_C15_C10_6 (Apple Silicon fast timebase used by kexts): with CNTKCTL_EL1.EL0VCTEN=1,
	// Hypervisor.framework traps this directly to EL2 with EC=0x18 instead of EL1.
	const mrsX0FastTimebase = 0xD53CFAC0
	e.memWrite(codeAddr, le32(mrsX0FastTimebase, 0xD503201F)) // mrs x0, S3_4_C15_C10_6; nop
	if err := e.start(codeAddr, codeAddr+8, 1_000_000); err != nil {
		t.Fatalf("start: %v", err)
	}
	if gotNum != 1 {
		t.Fatalf("interrupt number = %d, want 1", gotNum)
	}
	if gotPC != codeAddr {
		t.Fatalf("trap pc = %#x, want %#x", gotPC, codeAddr)
	}
	if got := e.reg(regX0); got != 0x12345678 {
		t.Fatalf("x0 = %#x, want 0x12345678", got)
	}
}

// TestNativeProtectForgetsOnlyWhatChanged checks that a change of protection has the space's
// translations forgotten only if a page's protection changed, and the instruction cache made
// new only for a page made executable.
func TestNativeProtectForgetsOnlyWhatChanged(t *testing.T) {
	requireNative(t)
	e, err := newVMEngine(testVMHooks{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	ve := e.(*vmEngine)
	ve.memMap(codeAddr, 2*pageSize, protRead|protWrite)
	step := func(what string, prot uint32, wantTLB, wantICache bool) {
		t.Helper()
		tlb, ic := ve.tlbGen.Load(), ve.icacheGen.Load()
		ve.memProtect(codeAddr, 2*pageSize, prot)
		if got := ve.tlbGen.Load() != tlb; got != wantTLB {
			t.Errorf("%s: translations forgotten %v, want %v", what, got, wantTLB)
		}
		if got := ve.icacheGen.Load() != ic; got != wantICache {
			t.Errorf("%s: instruction cache made new %v, want %v", what, got, wantICache)
		}
	}
	step("same protection", protRead|protWrite, false, false)
	step("read-only", protRead, true, false)
	step("made executable", protRead|4, true, true)
	step("executable again", protRead|4, false, false)
	step("executable and writable", protAll, true, false)
	// One page of two changes: both are set, and the space forgets.
	ve.memProtect(codeAddr, pageSize, protRead)
	step("one page made executable", protRead|4, true, true)

	// Code run after the change sees what the page holds.
	ve.memProtect(codeAddr, pageSize, protAll)
	ve.memWrite(codeAddr, le32(0xD2800540, 0xD503201F)) // mov x0, #42; nop
	ve.memProtect(codeAddr, pageSize, protRead|4)
	if err := ve.start(codeAddr, codeAddr+4, 1_000_000); err != nil {
		t.Fatal(err)
	}
	if got := ve.reg(regX0); got != 42 {
		t.Fatalf("x0 = %d, want 42", got)
	}
}
