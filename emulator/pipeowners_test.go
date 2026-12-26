package emulator

import (
	"slices"
	"testing"
)

func TestPipeAsyncOwnerChanges(t *testing.T) {
	m := &Machine{clock: newClock()}
	// kern_sig.c records kauth_getruid() even if effective IDs differ.
	writer := &Process{m: m, pid: 11, uid: 502, others: &otherIDs{ruid: 501}}
	leader := &Process{m: m, pid: 12}
	member := &Process{m: m, pid: 13, pgroup: leader.pid}
	m.procs = []*Process{writer, leader, member}
	catchAsyncSignals(m)
	q := &pipe{size: pipeSize, alloc: pipeBuf, readers: 1, writers: 1}
	r, w := &pipeFD{pipe: q}, &pipeFD{pipe: q}
	w.flags = flagWriteOnly
	r.setAsync(true)
	setOwner := func(owner int32) {
		t.Helper()
		if ret, ok := r.fcntlSpecial(writer, 6, uint64(owner)); !ok || ret != 0 {
			t.Fatalf("F_SETOWN(%d): %d %t", owner, ret, ok)
		}
	}
	write := func(want ...*Process) {
		t.Helper()
		if n := writer.pipeWrite(w, []byte{'x'}); n != 1 {
			t.Fatalf("write: %d", n)
		}
		for _, p := range m.procs {
			var expected []pendingSignal
			if slices.Contains(want, p) {
				expected = []pendingSignal{{sig: 23, pid: writer.pid, uid: 501, status: 23, to: p.current}}
			}
			if !slices.Equal(p.pending, expected) {
				t.Fatalf("owner %d, PID %d got %+v, want %+v", q.owner[pipeReadEnd], p.pid, p.pending, expected)
			}
			p.pending = nil
		}
	}

	setOwner(int32(leader.pid))
	write(leader)
	setOwner(int32(member.pid))
	write(member)
	setOwner(-int32(leader.pid))
	write(leader, member)
	member.pgroup = member.pid
	write(leader)
	leader.exited = true
	write()
	setOwner(int32(leader.pid))
	write()
	setOwner(0)
	write()
}
