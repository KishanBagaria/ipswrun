package emulator

import "testing"

func TestSnapshotFileAliases(t *testing.T) {
	m, _ := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	onMain(func() {
		id := fileID{dataFiles.dev, 12345}
		m.saw(id, "/tmp/other")
		m.saw(id, "/tmp/preferred")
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
		if got := r.seen[id]; got != "/tmp/preferred" {
			t.Errorf("preferred name after restore = %q", got)
		}
		r.unsaw("/tmp/preferred", false)
		if got := r.seen[id]; got != "/tmp/other" {
			t.Errorf("surviving name after restore = %q", got)
		}
	})
}
