package emulator

import (
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// A quoted tab displays as ^I. Its erase consumes two columns even
// after a restore, and the next unquoted tab uses the surviving column.
func TestSnapshotTTYQuotedTab(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	var snap *Snapshot
	var err error
	onMain(func() {
		m.pipes++
		tty := &terminal{id: m.pipes, clock: m.clock, firsts: 1, seconds: 1, was: true}
		tty.reset()
		tty.output |= termTabs
		m.terminals = []*terminal{tty}
		p.newFD(&ttyFD{refFD: refFD{fdBase: fdBase{flags: 2}, refs: 1}, tty: tty, first: true})
		p.terminalType(tty, []byte{'a', tty.characters[ccLiteral], '\t'})
		tty.shown = nil
		snap, err = m.Snapshot()
		p.terminalRub(tty)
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
	tty := restored.terminals[0]
	onMain(func() { restored.Main().terminalType(tty, []byte{tty.characters[ccErase], '\t'}) })
	if string(tty.shown) != "\b \b\b \b       " || tty.column != 8 || len(tty.quoted) != 0 {
		t.Fatalf("echo %q column %d quoted %v", tty.shown, tty.column, tty.quoted)
	}
}
