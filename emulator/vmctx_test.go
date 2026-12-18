//go:build (darwin && arm64) || (linux && arm64)

package emulator

import "testing"

// TestWorkerTakesBackContextOfIdleVCPU: a context another vCPU that runs no guests has loaded
// (the kexts', run on the spare for the coordinator) is given back to RAM once when a worker
// asks of it, and its registers read there, not each sent for to that vCPU's thread.
func TestWorkerTakesBackContextOfIdleVCPU(t *testing.T) {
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
	ve.memWrite(codeAddr, le32(0xD2800540, 0xD503201F)) // mov x0, #42; nop
	ctx := ve.curCtx
	cs[0].do(func() {
		if err = ve.runOnVCPU(cs[0], ctx, codeAddr, codeAddr+4, 1_000_000); err != nil {
			return
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if c := ctx.vcpu.Load(); c != cs[0] {
		t.Skipf("the context is not left loaded on the vCPU that ran it (%v)", c)
	}
	var x0 uint64
	var after *vmVCPU
	cs[1].do(func() {
		cs[1].inWorker.Store(true)
		defer cs[1].inWorker.Store(false)
		x0 = ve.reg(regX0)
		after = ctx.vcpu.Load()
	})
	if x0 != 42 {
		t.Errorf("x0 = %d, want 42", x0)
	}
	if after != nil {
		t.Errorf("the context is still loaded on vCPU %d after a worker read it", after.index)
	}
}
