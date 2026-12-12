package emulator

import (
	"testing"
	"time"
)

func TestForcedIdle(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 0
		m := p.m
		ctl := func(op, class, us uint64, want int64) {
			t.Helper()
			if got := p.result(t, "sfi_ctl", op, class, us, 0); got != want {
				t.Errorf("sfi_ctl(%d,%d,%d) = %d want %d", op, class, us, got, want)
			}
		}
		pidctl := func(pid, flags uint64, want int64) {
			t.Helper()
			if got := p.result(t, "sfi_pidctl", 1, pid, flags, 0); got != want {
				t.Errorf("set flags %d for %d = %d want %d", flags, pid, got, want)
			}
		}
		pid := uint64(p.pid)
		pidctl(0, 1, -eINVAL)
		pidctl(999999, 1, -eSRCH)
		pidctl(pid, 1, 0)
		pidctl(1, 1, 0)
		if !m.sfi.LaunchdManaged || !p.sfiManaged {
			t.Error("lost management flags")
		}
		if got := p.result(t, "sfi_pidctl", 2, pid, 0, dataAddr); got != 0 || p.u32(dataAddr) != 1 {
			t.Error("managed process query")
		}
		ctl(1, 0, 1<<32, -eINVAL)
		ctl(3, 0, 1, -eINVAL)
		ctl(3, 18, 0, -eINVAL)
		ctl(3, 4, 1, 0)
		if got := p.result(t, "sfi_ctl", 4, 4, 0, dataAddr); got != 0 || p.u64(dataAddr) != 500 {
			t.Error("off-time floor")
		}
		ctl(1, 0, 500, -eINVAL)
		ctl(1, 0, 2000, 0)
		ctl(3, 4, 2000, -eINVAL)
		start := m.clock.boot.Add(m.sfi.Next)
		resume := start.Add(500 * time.Microsecond)
		if got := m.sweepSFI(start.Add(-time.Microsecond)); !got.Equal(start) {
			t.Errorf("first deadline %s want %s", got, start)
		}
		if got := m.sweepSFI(start); !got.Equal(resume) {
			t.Errorf("resume %s want %s", got, resume)
		}
		if _, worker := m.next(); worker != nil {
			t.Error("dispatched idle class")
		}
		if p.canContinue() {
			t.Error("continued during forced idle")
		}
		p.current.darwinBG = true
		if !p.canContinue() {
			t.Error("unaffected class lost its turn")
		}
		if _, worker := m.next(); worker != p.current {
			t.Error("unrelated class stalled")
		}
		p.current.darwinBG = false
		ctl(3, 4, 0, 0)
		if got := m.sweepSFI(start.Add(time.Microsecond)); !got.Equal(resume) {
			t.Errorf("cancel changed pending wake: %s", got)
		}
		if got := m.sweepSFI(resume); !got.IsZero() || !p.dispatchable(p.current) {
			t.Error("pending wake did not release thread")
		}
		if got, ok := p.usage.wakes.forcedTime("MANAGED"); !ok || got != durationTicks(500*time.Microsecond) {
			t.Errorf("forced wait = %d", got)
		}
		ctl(1, 0, 0, 0)
		pidctl(0, 2, 0)
		if m.sfi.LaunchdManaged || p.sfiManaged || m.sfi.active() {
			t.Error("cancel all")
		}
	})
}
