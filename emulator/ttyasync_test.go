package emulator

import "testing"

func TestTTYAsyncForeground(t *testing.T) {
	m := &Machine{clock: newClock()}
	writer := &Process{m: m, pid: 20, uid: 501}
	leader := &Process{m: m, pid: 21}
	front := &Process{m: m, pid: 22, session: leader.pid, controlt: true}
	member := &Process{m: m, pid: 23, session: leader.pid, pgroup: front.pid, controlt: true}
	detached := &Process{m: m, pid: 24, session: leader.pid, pgroup: front.pid}
	m.procs = []*Process{writer, leader, front, member, detached}
	catchAsyncSignals(m)
	tty := &terminal{clock: m.clock, firsts: 1, seconds: 1, was: true}
	tty.reset()
	leader.takeTerminal(tty)
	master := &ttyFD{tty: tty, first: true}
	slave := &ttyFD{tty: tty}
	for _, tc := range []struct {
		owner uint32
		want  int64
	}{
		{0, -ePERM},
		{writer.pid, -ePERM},
		{99, -eSRCH},
		{member.pid, 0},
	} {
		if r, handled := slave.fcntlSpecial(leader, 6, uint64(tc.owner)); !handled || r != tc.want {
			t.Fatalf("F_SETOWN(%d) = %d, handled %t", tc.owner, r, handled)
		}
	}
	if r, _ := master.fcntlSpecial(writer, 5, 0); r != int64(-front.pid) {
		t.Fatalf("F_GETOWN on primary = %d", r)
	}
	if r, _ := slave.fcntlSpecial(writer, 5, 0); r != -eNOTTY {
		t.Fatalf("F_GETOWN outside session = %d", r)
	}
	master.fcntlSpecial(writer, 4, flagAsync)
	writer.terminalType(tty, []byte("abc"))
	if len(front.pending) != 0 {
		t.Fatal("partial line sent SIGIO")
	}
	writer.terminalType(tty, []byte{'\n'})
	want := pendingSignal{sig: 23, pid: writer.pid, uid: writer.uid, status: 23}
	for _, p := range []*Process{front, member} {
		want.to = p.current
		if len(p.pending) != 1 || p.pending[0] != want {
			t.Fatalf("PID %d pending %+v", p.pid, p.pending)
		}
		p.pending = nil
	}
	if len(writer.pending)+len(leader.pending)+len(detached.pending) != 0 {
		t.Fatal("signal outside the controlling foreground group")
	}
	slave.fcntlSpecial(front, 4, 0)
	writer.terminalType(tty, []byte{'\n'})
	if len(front.pending)+len(member.pending) != 0 || master.flags&flagAsync == 0 {
		t.Fatal("disabling from replica did not preserve primary file flags")
	}
}

func TestSnapshotTTYAsync(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	var snap *Snapshot
	var err error
	var fd uint64
	onMain(func() {
		m.pipes++
		tty := &terminal{id: m.pipes, clock: m.clock, firsts: 1, seconds: 1, was: true}
		tty.reset()
		m.terminals = []*terminal{tty}
		p.takeTerminal(tty)
		f := &ttyFD{refFD: refFD{refs: 1}, tty: tty, first: true}
		fd = p.newFD(f)
		f.fcntlSpecial(p, 4, flagAsync)
		snap, err = m.Snapshot()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	var restored *Machine
	onMain(func() {
		restored, err = snap.Instantiate(SnapshotRunConfig{Config: Config{Backend: BackendUnicorn, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache}})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer onMain(restored.Close)
	q := restored.Main()
	f := q.fds[fd].(*ttyFD)
	if !f.tty.async || f.flags&flagAsync == 0 || f.tty != q.ownTerminal() {
		t.Fatal("lost tty async state on restore")
	}
	watch := &signalWatch{event: kevent{ident: 23, filter: filterSignal}, disabled: true}
	q.kqueue(0).signals[watchKey{ident: 23}] = watch
	q.openReplica(f.tty, 0)
	if watch.count != 1 {
		t.Fatalf("replica open signaled %d times", watch.count)
	}
	watch.count = 0
	q.terminalClosed(&ttyFD{refFD: refFD{refs: 1}, tty: f.tty})
	if watch.count != 0 {
		t.Fatal("a non-final close posted SIGIO")
	}
	q.terminalLastClose(f.tty)
	if watch.count != 2 || f.tty.async {
		t.Fatalf("final replica close: count %d, async %t", watch.count, f.tty.async)
	}
}
