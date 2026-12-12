package emulator

import "testing"

// Exercise PURGE_ALL within the emulator only. It must not touch
// nonvolatile objects, including ones at the same address in another task.
func TestGuestPurgeAll(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		q, err := p.m.newProcess(p.exePath, p.exe, GuestExe)
		if err != nil {
			t.Fatal(err)
		}
		alloc := func(task *Process, flags uint64) uint64 {
			t.Helper()
			a := sysMmap(task, []uint64{0, pageSize, 3, 0x1000 | flags, 2, 0})
			if a < 0 {
				t.Fatal(a)
			}
			task.write(uint64(a), le32(42))
			return uint64(a)
		}
		keep, drop := alloc(p, 2), alloc(q, 2)
		q.setPurgeable(q.findRegion(drop), 1)
		shared := alloc(p, 1)
		r := p.findRegion(shared)
		alias := q.addRegion(r.inherited())
		q.setPurgeable(alias, 1)
		if r.volatile != 1 || q.u32(shared) != 42 {
			t.Fatal("missing shared state")
		}
		p.write(dataAddr, le32(123))
		args := []uint64{uint64(machTaskSelf(p, nil)), 0, 2, dataAddr}
		if got := machPurgableControl(p, args); got != 0 || p.u32(dataAddr) != 123 {
			t.Fatalf("purge all: %d", got)
		}
		if p.u32(keep) != 42 || q.isMapped(drop) || q.u32(drop) != 0 {
			t.Fatal("private purge")
		}
		if r.volatile != 2 || alias.volatile != 2 || p.isMapped(shared) || q.isMapped(shared) || p.u32(shared) != 0 || q.u32(shared) != 0 {
			t.Fatal("shared purge")
		}
	})
}
