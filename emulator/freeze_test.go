package emulator

import (
	"strings"
	"testing"
)

// While another process has the data volume frozen (F_FREEZE_FS), a call that changes a file of
// it waits with its registers as they were, to be made again from the start once the volume is
// thawed, whatever form of the call and however the path is put (tests/kernel/files/freezefs.c
// holds the measured calls against a Mac); one whose name is nowhere is EFAULT then and there.
func TestFreezeHolds(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		other := &Process{m: p.m}
		p.m.frozenBy, p.m.frozenMount = other, dataMount
		const name, guard = dataAddr, dataAddr + 0x100
		th := p.current
		held := func(call string, args ...uint64) bool {
			t.Helper()
			num := number(t, call)
			for i := range 8 {
				p.setX(i, 0)
			}
			for i, a := range args {
				p.setX(i, a)
			}
			p.uc.setReg(regPC, codeAddr+4)
			p.bsd(num)
			if th.state != waiting || th.kind != waitFreeze {
				return false
			}
			if pc := p.uc.reg(regPC); pc != codeAddr {
				t.Errorf("%s: held at %#x, not at its svc", call, pc)
			}
			for i, a := range args {
				if p.x(i) != a {
					t.Errorf("%s: held with x%d %#x, not %#x", call, i, p.x(i), a)
				}
			}
			th.state, th.kind = runnable, 0
			return true
		}
		p.write(name, str("/dev/../Users/emu/made"))
		if !held("mkdir", name, 0o755) {
			t.Error("mkdir by a path through /dev is not held")
		}
		p.write(name, str(GuestHome+"/made"))
		for _, c := range []struct {
			call string
			args []uint64
		}{
			{"open_extended", []uint64{name, oCreate | 1, 0, 0, 0o644, 0}},
			{"guarded_open_np", []uint64{name, guard, 0, oCreate | 1, 0o644}},
			{"open_dprotected_np", []uint64{name, oCreate | 1, 0, 0, 0o644}},
			{"mkdir_extended", []uint64{name, 0, 0, 0o755, 0}},
			{"delete", []uint64{name}},
		} {
			if !held(c.call, c.args...) {
				t.Errorf("%s of the frozen volume is not held", c.call)
			}
		}
		if held("open_extended", name, 0, 0, 0, 0, 0) {
			t.Error("open_extended to read is held")
		}
		if x0, carry, stopped := p.trap(number(t, "unlink"), nowhere); stopped != "" || !carry || x0 != eFAULT {
			t.Errorf("unlink of a name that is nowhere: x0 %d carry %t stopped %q", x0, carry, stopped)
		}

		// Another process's freeze of the same volume waits, and is made again from the start.
		p.uid = 0
		p.write(name, str(GuestHome))
		dir := uint64(p.doOpen(GuestHome, 0, 0))
		if !held("fcntl", dir, 53, 0) {
			t.Error("a freeze while the volume is frozen is not held")
		}

		// The process that froze it thaws by a descriptor of the volume; of another volume it stops.
		p.m.frozenBy = p
		root := p.doOpen("/", 0, 0)
		if x0, _, stopped := p.trap(number(t, "fcntl"), uint64(root), 54); root < 0 || !strings.Contains(stopped, "F_THAW_FS") {
			t.Errorf("thaw of another volume: x0 %d, stopped %q", x0, stopped)
		}
		if got := p.result(t, "fcntl", dir, 54); got != 0 || p.m.frozenBy != nil {
			t.Errorf("thaw = %d, frozen by %v", got, p.m.frozenBy)
		}

		// An asynchronous write, which a kernel's worker would hold while the call returns, stops.
		p.m.frozenBy, p.m.frozenMount = other, dataMount
		file := p.doOpen(GuestHome+"/made", oCreate|2, 0o644)
		cb := make([]byte, aiocbSize)
		le.PutUint32(cb[0:], uint32(file))
		le.PutUint64(cb[16:], name)
		le.PutUint64(cb[24:], 1)
		p.write(guard, cb)
		if x0, carry, stopped := p.trap(number(t, "aio_write"), guard); file < 0 || !strings.Contains(stopped, "asynchronous write") {
			t.Errorf("aio_write of the frozen volume: x0 %d carry %t stopped %q", x0, carry, stopped)
		}
	})
}
