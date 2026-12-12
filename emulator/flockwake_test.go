package emulator

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSnapshotFlockWakeAll(t *testing.T) {
	data := t.TempDir()
	if err := os.WriteFile(filepath.Join(data, "file"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), data, "")
	onMain(func() {
		const path = "/var/mobile/test/file"
		holder := p.doOpen(path, oExclusiveLock, 0)
		other := p.doOpen(path, 2, 0)
		if holder < 0 || other < 0 {
			t.Errorf("open: %d %d", holder, other)
			return
		}
		p.write(dataAddr, le64(0, 1, lockWrite<<32, 0, 5000000))
		if err := p.setRangeTimed(p.fds[uint64(other)], dataAddr, true, nil); err != 0 || p.current.expired == nil {
			t.Errorf("range wait: %d", err)
			return
		}
		th := p.current
		th.expired()
		th.expired = nil
		th.wake()
		snap, err := m.Snapshot()
		if err != nil {
			t.Error(err)
			return
		}
		defer snap.Close()
		r, err := snap.Instantiate(SnapshotRunConfig{Config: Config{Backend: BackendUnicorn, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache}})
		if err != nil {
			t.Error(err)
			return
		}
		defer r.Close()
		q := r.Main()
		if len(r.ranges) != 1 {
			t.Errorf("restored %d locked files", len(r.ranges))
			return
		}
		for id := range r.ranges {
			for _, how := range []uint64{lockShared, lockExclusive} {
				if sysFlock(q, []uint64{uint64(holder), how}) != 0 || !r.ranges[id][0].wakeAll {
					t.Error("changing lock type lost the previous range wait")
				}
			}
		}
	})
}
