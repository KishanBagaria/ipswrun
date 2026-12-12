package emulator

import (
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func TestFIFODetachedSnapshot(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	const path = "/var/mobile/test/fifo"
	if r := p.doMkfifo(path, 0600); r != 0 {
		t.Fatalf("mkfifo %d", r)
	}
	n := p.doOpen(path, 2, 0)
	if n < 0 || p.doUnlink(path, false) != 0 {
		t.Fatalf("open/unlink fd %d", n)
	}
	var snap *Snapshot
	var err error
	onMain(func() { snap, err = m.Snapshot() })
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	cfg := SnapshotRunConfig{Backend: BackendUnicorn, Unicorn: testUnicornForBackend(t, BackendUnicorn), Cache: &dyldcache.Cache{}, Home: t.TempDir(), Data: t.TempDir()}
	cfg.Mounts = []Mount{{Guest: "/var/mobile/test", Host: cfg.Data, Data: true}}
	var restored *Machine
	onMain(func() { restored, err = snap.Instantiate(cfg) })
	if err != nil {
		t.Fatal(err)
	}
	defer onMain(restored.Close)
	after := restored.Main()
	if r := sysFchmod(after, []uint64{uint64(n), 0610}); r != 0 {
		t.Fatalf("fchmod %d", r)
	}
	for proc, want := range map[*Process]uint16{p: 0600, after: 0610} {
		b, errno := proc.fstatOf(uint64(n))
		if errno != 0 || le.Uint16(b[4:])&07777 != want || le.Uint16(b[6:]) != 0 || le.Uint64(b[8:]) == 0 {
			t.Fatalf("expected detached FIFO mode %o, got %x errno %d", want, b, errno)
		}
	}
}
