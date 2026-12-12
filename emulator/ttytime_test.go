package emulator

import (
	"testing"
	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// The first byte starts an inter-byte timer. Its expiry must copy the
// partial input to the restored process, even across an iovec boundary.
func TestSnapshotTTYReadTimeout(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	var snap *Snapshot
	var err error
	onMain(func() {
		m.pipes++
		tty := &terminal{id: m.pipes, clock: m.clock, firsts: 1, seconds: 1, was: true, typed: []byte("ab")}
		tty.characters[ccLeast], tty.characters[ccTime] = 3, 2
		f := &ttyFD{refFD: refFD{fdBase: fdBase{flags: 2}, refs: 1}, tty: tty}
		p.newFD(f)
		p.terminalRead(f, []stretch{{dataAddr, 1}, {dataAddr + 2, 4}})
		snap, err = m.Snapshot()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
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
	if w.state != waiting || w.pipeOp == nil || w.pipeOp.timed != w || w.pipeOp.had != 2 || w.timerDelay != 200*time.Millisecond || w.expired == nil {
		t.Fatal("restored terminal read lost its inter-byte timer")
	}
	var got result
	var dataRead string
	onMain(func() {
		got = w.expired()
		dataRead = string(q.read(dataAddr, 3))
	})
	if got.carry || got.x0 != 2 || dataRead != "a\x00b" || w.pipeOp != nil {
		t.Fatalf("restored read result %+v bytes %q", got, dataRead)
	}
}
