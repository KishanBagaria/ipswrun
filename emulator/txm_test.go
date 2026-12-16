package emulator

import (
	"reflect"
	"strings"
	"testing"
)

// The calls TXM makes of the page table monitor, from code of the test's own in its place.
func TestTXMCalls(t *testing.T) {
	p := newProcess(t)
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
