package emulator

import "testing"

func TestThreadControl(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		self := p.current
		port := uint64(self.port)
		for _, class := range []uint64{3, 6, 1} {
			if r := sysBsdthreadCtl(p, []uint64{0x40, port, 128 << class, 77}); r != 0 {
				t.Errorf("override start: %d", r)
			}
		}
		copy := self.control.clone()
		copy.endOverride(77)
		if got := copy.Explicit[77]; got.Count != 2 || got.Class != 6 {
			t.Errorf("peak changed during release: %+v", got)
		}
		if self.control.Explicit[77].Count != 3 {
			t.Error("snapshot shares mutable override state")
		}
		for range 3 {
			sysBsdthreadCtl(p, []uint64{0x80, port, 77, 0})
		}
		if len(self.control.Explicit) != 0 {
			t.Error("override survived final release")
		}
		self.pthread = dataAddr
		p.write(dataAddr, le32(self.port+4))
		boost := []uint64{0x400, port, 0x1000, dataAddr}
		if sysBsdthreadCtl(p, boost) != 0 || self.control.Dispatch != 0 {
			t.Error("boosted after lock ownership changed")
		}
		p.write(dataAddr, le32(self.port&^3))
		if sysBsdthreadCtl(p, boost) != 0 || self.control.Dispatch != 5 {
			t.Error("lost owner's boost")
		}
		if sysBsdthreadCtl(p, []uint64{0x200, 0, 0, 0}) != 0 || self.control.Dispatch != 0 {
			t.Error("failed to reset boost")
		}
	})
}

func TestWorkerSignalPolicy(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const usr1 = 1 << 29
		p.current.pthread = dataAddr
		if sysBsdthreadCtl(p, []uint64{0x4000, usr1, 0, 0}) != 0 {
			t.Error("SIGUSR1 refused")
		}
		if sysBsdthreadCtl(p, []uint64{0x4000, 1 << (sigKill - 1), 0, 0}) != -eINVAL {
			t.Error("SIGKILL accepted")
		}
		p.current.sigmask = 0
		sysWorkqKernreturn(p, []uint64{4, 0, 0, 0})
		if got := p.current.sigmask; got != workqBlocked&^usr1 {
			t.Errorf("worker returned with signal mask %#x", got)
		}
	})
}
