//go:build (darwin && arm64) || (linux && arm64)

package emulator

import "testing"

// TestNativeCounterSameOnEveryVCPU reads CNTVCT_EL0, which EL0 reads directly, on one vCPU and
// then another, back and forth: a thread moved between vCPUs must never see it go back, as on
// a real machine, where every core reads one system counter.
func TestNativeCounterSameOnEveryVCPU(t *testing.T) {
	requireNative(t)
	cs, err := vmEnsureVCPUs(2)
	if err != nil {
		t.Skipf("two vCPUs: %v", err)
	}
	e, err := newVMEngine(testVMHooks{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	ve := e.(*vmEngine)
	ve.memMap(codeAddr, pageSize, protAll)
	const mrsX0CNTVCT, isb = 0xD53BE040, 0xD5033FDF
	ve.memWrite(codeAddr, le32(isb, mrsX0CNTVCT, 0xD503201F))
	read := func(c *vmVCPU) (v uint64) {
		var err error
		c.do(func() {
			err = ve.runOnVCPU(c, ve.curCtx, codeAddr, codeAddr+8, 1_000_000)
			v = ve.curCtx.get(0)
		})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	prev := read(cs[0])
	for i := range 200 {
		c := cs[(i+1)%2]
		now := read(c)
		if now < prev {
			t.Fatalf("CNTVCT_EL0 went back by %d ticks moving to vCPU %d (read %d: %d after %d)", prev-now, c.index, i, now, prev)
		}
		prev = now
	}
}
