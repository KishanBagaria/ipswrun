//go:build (darwin && arm64) || (linux && arm64)

package emulator

import "testing"

// BenchmarkVMReg reads and writes a register of a thread whose registers are in memory, and of
// one loaded on the vCPU the caller runs on, as a system call's handler does.
func BenchmarkVMReg(b *testing.B) {
	if NativeBackend() == "" || vmSetup() != nil {
		b.Skip("no native backend")
	}
	e, err := newVMEngine(testVMHooks{})
	if err != nil {
		b.Fatal(err)
	}
	defer e.close()
	ve := e.(*vmEngine)
	b.Run("saved", func(b *testing.B) {
		b.ReportAllocs()
		for i := range b.N {
			ve.setReg(regX0+1, uint64(i))
			if ve.reg(regX0+1) != uint64(i) {
				b.Fatal("x1")
			}
		}
	})
	b.Run("loaded", func(b *testing.B) {
		c := vm.vcpus[0]
		c.do(func() {
			c.load(ve, ve.curCtx)
			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				ve.setReg(regX0+1, uint64(i))
				if ve.reg(regX0+1) != uint64(i) {
					b.Fatal("x1")
				}
			}
			b.StopTimer()
			c.detachLoaded()
		})
	})
}
