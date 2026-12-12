package emulator

import (
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// A reopened replica waits for the last close to drain, even with O_NONBLOCK.
// Resume the same snapshot both by reading that output and by timing out.
func TestSnapshotTTYReopen(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	var snap *Snapshot
	var err error
	onMain(func() {
		m.pipes++
		tty := &terminal{id: m.pipes, clock: m.clock, number: 1, firsts: 1, was: true, granted: true, unlocked: true, shown: []byte("old")}
		tty.reset()
		m.terminals = []*terminal{nil, tty}
		p.newFD(&ttyFD{refFD: refFD{fdBase: fdBase{flags: 2}, refs: 1}, tty: tty, first: true})
		p.terminalLastClose(tty)
		p.openTerminal(tty.name(), 2|flagNonblock|oCloexec|0x20000)
		snap, err = m.Snapshot()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	for _, drain := range []bool{false, true} {
		data := t.TempDir()
		cfg := SnapshotRunConfig{Backend: BackendUnicorn, Unicorn: testUnicornForBackend(t, BackendUnicorn), Cache: &dyldcache.Cache{}, Home: t.TempDir(), Data: data, Mounts: []Mount{{Guest: "/var/mobile/test", Host: data, Data: true}}}
		var restored *Machine
		onMain(func() { restored, err = snap.Instantiate(cfg) })
		if err != nil {
			t.Fatal(err)
		}
		defer onMain(restored.Close)
		q := restored.Main()
		w := q.threads[0]
		op := w.pipeOp
		if w.state != waiting || op == nil || !op.opening || op.timed != w || w.expired == nil {
			t.Fatal("restored terminal open lost its wait or deadline")
		}
		f := op.f.(*ttyFD)
		if q.terminalNamed(f.tty.name()) != f.tty || q.fds[op.number] != f || !w.deadline.Equal(f.tty.until) {
			t.Fatal("restored terminal name, reservation or deadline changed")
		}
		var got *result
		onMain(func() {
			if drain {
				f.tty.shown = nil
				q.terminalChanged(f.tty)
				got = w.answer
			} else {
				restored.clock.advanceTo(w.deadline)
				r := w.expired()
				got = &r
			}
		})
		if got == nil || got.carry || got.x0 != op.number || w.pipeOp != nil || f.dead || f.tty.seconds != 1 ||
			len(f.tty.shown) != 0 || !q.cloexec[op.number] || q.clofork[op.number] {
			t.Fatalf("drain %t: failed to complete restored open: %+v", drain, got)
		}
	}
}
