package emulator

import "testing"

func TestPipeAsyncGuestGroup(t *testing.T) {
	m := &Machine{}
	writer := &Process{m: m, pid: 11, uid: 501}
	leader := &Process{m: m, pid: 12}
	member := &Process{m: m, pid: 13, pgroup: 12}
	exited := &Process{m: m, pid: 14, pgroup: 12, exited: true}
	m.procs = []*Process{writer, leader, member, exited}
	q := &pipe{size: pipeSize, alloc: pipeBuf, readers: 1, writers: 1}
	f := &pipeFD{pipe: q}
	f.fcntlSpecial(leader, 6, uint64(-leader.pid))
	f.fcntlSpecial(leader, 4, flagAsync)
	if r, ok := f.fcntlSpecial(leader, 5, 0); !ok || r != int64(leader.pid) {
		t.Fatalf("F_GETOWN: %d %t", r, ok)
	}
	writer.pipeSignal(q, pipeWriteEnd)
	if len(leader.pending)+len(member.pending) != 0 {
		t.Fatal("notification for wrong end")
	}
	writer.pipeSignal(q, pipeReadEnd)
	for _, p := range []*Process{leader, member} {
		if len(p.pending) != 1 || p.pending[0].sig != 23 || p.pending[0].pid != writer.pid {
			t.Fatalf("PID %d: %+v", p.pid, p.pending)
		}
	}
	if len(writer.pending)+len(exited.pending) != 0 {
		t.Fatal("notification outside live guest group")
	}
	member.pending = nil
	f.fcntlSpecial(leader, 4, 0)
	writer.pipeSignal(q, pipeReadEnd)
	if len(member.pending) != 0 {
		t.Fatal("SIGIO remained enabled")
	}
}
