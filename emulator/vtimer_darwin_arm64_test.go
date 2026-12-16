package emulator

import "testing"

// TestNativeVtimerOffsetSameOnEveryVCPU checks that Hypervisor.framework holds the same virtual
// counter offset for every vCPU, whatever it gives a new one.
func TestNativeVtimerOffsetSameOnEveryVCPU(t *testing.T) {
	requireNative(t)
	cs, err := vmEnsureVCPUs(2)
	if err != nil {
		t.Skipf("two vCPUs: %v", err)
	}
	offsets := make([]uint64, len(cs))
	for i, c := range cs {
		c.do(func() {
			v := c.be.(*hvfVCPU)
			if r := v.host.getVtimerOffset(v.vcpu, &offsets[i]); r != 0 {
				t.Errorf("vCPU %d: hv_vcpu_get_vtimer_offset %#x", i, uint32(r))
			}
		})
	}
	for i, off := range offsets {
		if off != offsets[0] {
			t.Errorf("vCPU %d's virtual counter offset is %d, vCPU 0's %d", i, off, offsets[0])
		}
	}
}
