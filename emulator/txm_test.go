package emulator

import (
	"reflect"
	"strings"
	"testing"
)

// The calls TXM makes of the page table monitor, from code of the test's own in its place, on
// the default backend and on Unicorn, where a call that stops the run is answered outside
// Unicorn's callback.
func TestTXMCalls(t *testing.T) {
	t.Run("default", func(t *testing.T) { testTXMCalls(t, newProcess(t)) })
	t.Run("unicorn", func(t *testing.T) {
		_, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
		testTXMCalls(t, p)
	})
}

func testTXMCalls(t *testing.T, p *Process) {
	k := newTestKextHost(t, p)
	const frames, page = txmArenaBase, txmArenaBase + pageSize
	k.mapZero(txmImageBase, pageSize, protAll)
	k.mapZero(txmArenaBase, 4*pageSize, 3)
	k.txm = &txmHost{lo: txmImageBase, hi: txmImageBase + pageSize, frames: frames}

	// call runs svc #0 with the call in x16, then leaves for the kernel with x0 as it was left.
	call := func(number uint64, args ...uint64) (x0 uint64, stopped *stop) {
		code := []uint32{
			0xD4000001, // svc #0
			0xD4000001 | 0x25<<5,
			0xD2E02010, // mov x16, #1 << 56
			0xD4000001,
		}
		k.write(txmImageBase, le32(code...))
		defer func() {
			if r := recover(); r != nil {
				st, ok := r.(stop)
				if !ok {
					panic(r)
				}
				stopped = &st
			}
		}()
		saved := k.saveRegs()
		defer k.restoreRegs(saved)
		k.uc.setReg(xrID(16), number)
		k.uc.setReg(regX29, 0)
		for i, a := range args {
			k.setX(i, a)
		}
		return k.runFrom(txmImageBase), nil
	}
	onMain(func() {
		if x0, st := call(sptmRegisterTable, 0, 0x1234, 1<<sptmDomainXNU); st != nil || x0 != 0 || k.txm.entry != 0x1234 {
			t.Errorf("registering a table for the kernel: x0 %#x, entry %#x, %v", x0, k.txm.entry, st)
		}
		if _, st := call(sptmRegisterTable, 1, 0x5678, 1<<2); st != nil || k.txm.entry != 0x1234 {
			t.Errorf("a table for another domain: entry %#x, %v", k.txm.entry, st)
		}
		if x0, st := call(sptmRetype, page, 0, 0x2f, 0); st != nil || x0 != 0 || k.read(frames+16+2, 1)[0] != 0x2f {
			t.Errorf("retyping a page: x0 %#x, type %#x, %v", x0, k.read(frames+16+2, 1)[0], st)
		}
		for _, c := range []struct {
			what string
			args []uint64
		}{
			{"of type 0x0", []uint64{sptmRetype, page, 0, 0x30, 0}},
			{"not given", []uint64{sptmRetype, txmArenaBase + txmArenaSize, 0, 0x30, 0}},
			{"call 0x100000004", []uint64{1<<32 | 4}},
			{"second table", []uint64{sptmRegisterTable, 0, 0x1234, 1 << sptmDomainXNU}},
		} {
			if _, st := call(c.args[0], c.args[1:]...); st == nil || !strings.Contains(st.message, c.what) {
				t.Errorf("%#x: stopped with %v, want %q", c.args, st, c.what)
			}
		}
		k.write(page, []byte("no such thing\x00"))
		if _, st := call(sptmPanic, page); st == nil || !strings.Contains(st.message, "gives up: no such thing") {
			t.Errorf("a panic: %v", st)
		}
	})
	if got := k.txm.snap().host(); !reflect.DeepEqual(got, k.txm) {
		t.Errorf("saved and restored: %+v, want %+v", got, k.txm)
	}
	if (*txmHost)(nil).snap().host() != nil {
		t.Error("a host without TXM has one once restored")
	}
}

// A kernel with a monitor and no TXM to ask is left without a policy, and says why when asked.
func TestNoTXM(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	if k.m.cfg.TXM != nil {
		t.Skip("the test's machine has a TXM")
	}
	const fn = kextImageBase + 0x30000
	k.mapZero(fn, pageSize, protAll)
	k.symByName["_code_signing_configuration"] = fn
	onMain(func() { k.startCodeSigning(sptmKernel()) })
	if k.txm != nil || k.txmErr == nil || k.traps[fn] == nil {
		t.Errorf("txm %v, error %v, trap %v", k.txm, k.txmErr, k.traps[fn])
	}
}

// adrp, ldrX and ldrW are the instructions, adrp's page counted from the page it is in.
func adrp(rd, pages uint32) uint32   { return 0x90000000 | pages&3<<29 | pages>>2<<5 | rd }
func ldrX(rt, rn, off uint32) uint32 { return 0xF9400000 | off/8<<10 | rn<<5 | rt }
func ldrW(rt, rn, off uint32) uint32 { return 0xB9400000 | off/4<<10 | rn<<5 | rt }

// What code_signing_init reads of SPTMArgs is read through a register that holds a page: one that
// held a page and has since been given something else is not taken for it.
func TestFindSPTMArgs(t *testing.T) {
	const init = 0x20000
	at := txmCalls{init: init}
	at.findSPTMArgs([]uint32{
		adrp(8, 1),
		ldrW(9, 8, 4),
		0xAA0003E8, // mov x8, x0
		ldrX(9, 8, 0x10), ldrX(10, 9, 0x20), ldrX(11, 10, 0),
		adrp(12, 2),
		ldrX(13, 12, 0x58), ldrX(14, 13, 0x40), ldrX(15, 14, 0),
		0xAA0F03E0, // mov x0, x15
		0x910023E1, // add x1, sp, #8
		0x94000004, // bl .+16
	})
	if at.args != init+0x2000+0x58 || at.stacksOff != 0x40 || at.physical != init+12*4+16 {
		t.Errorf("SPTMArgs %#x, its stacks at %#x, the physical address by %#x", at.args, at.stacksOff, at.physical)
	}
}

// A kernel for many CPUs goes through the stacks in a loop, with an index (the M3 Max's of 27.2.1).
func TestFindSPTMArgsLoop(t *testing.T) {
	const init = 0x20000
	at := txmCalls{init: init}
	at.findSPTMArgs([]uint32{
		adrp(22, 2),
		ldrX(8, 22, 0xdd0), ldrX(8, 8, 0x30),
		0xF8757913, // ldr x19, [x8, x21, lsl #3]
		0x910083E1, // add x1, sp, #0x20
		0xAA1303E0, // mov x0, x19
		0x94000004, // bl .+16
	})
	if at.args != init+0x2000+0xdd0 || at.stacksOff != 0x30 || at.physical != init+6*4+16 {
		t.Errorf("SPTMArgs %#x, its stacks at %#x, the physical address by %#x", at.args, at.stacksOff, at.physical)
	}
}

// TXM's addresses are in the trampolines' span, past their pages: an address in the devices' window
// is a device's register, and one in the kexts' shared memory the devices' memory.
func TestTXMAddresses(t *testing.T) {
	if txmImageBase < kextTrampBase+8*pageSize || txmUnset+pageSize<<16 > kextSharedBase {
		t.Errorf("TXM's image at %#x and what it is not to use at %#x are not between %#x and %#x", txmImageBase, txmUnset, kextTrampBase+8*pageSize, kextSharedBase)
	}
}
