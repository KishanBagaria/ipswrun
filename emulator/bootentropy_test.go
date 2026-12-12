package emulator

import (
	"bytes"
	"testing"
)

func TestBootIdentity(t *testing.T) {
	a, b := newBootIdentity(), newBootIdentity()
	if a.Session == b.Session || a.Sentinel == b.Sentinel {
		t.Fatal("two boots reused their session or sandbox sentinel")
	}
	if u := parseUUID(a.Session); len(u) != 16 || u[6]>>4 != 4 || u[8]>>6 != 2 {
		t.Fatal("expected RFC 4122 version 4 session UUID")
	}
	// Independent SHA-256 vector with a NUL after the UUID.
	v := bootIdentity{Session: "01234567-89AB-4CDE-8012-3456789ABCDE", Salt: [4]byte{0, 1, 2, 3}}
	var hash [20]byte
	for i := range hash {
		hash[i] = byte(i)
	}
	if v.executableHash(hash) != "31e14e5cd2a5283ee286eeb1cfc0ceb5103ba6c6" {
		t.Error("unexpected executable boot hash")
	}
}

func TestSnapshotBootEntropy(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	dir := t.TempDir()
	onMain(func() {
		session, _ := p.sysctlValue("kern.bootsessionuuid")
		m.bootIdentity.Hostname, m.bootIdentity.HostnameSet = "before.local", true
		snap, err := m.Snapshot()
		if err != nil {
			t.Error(err)
			return
		}
		defer snap.Close()
		if err := snap.Save(dir); err != nil {
			t.Error(err)
			return
		}
		saved, err := LoadSnapshot(dir)
		if err != nil {
			t.Error(err)
			return
		}
		defer saved.Close()
		var previous []byte
		for range 2 {
			r, err := saved.Instantiate(SnapshotRunConfig{Config: Config{Backend: BackendUnicorn, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache}})
			if err != nil {
				t.Error(err)
				return
			}
			defer r.Close()
			q := r.Main()
			if r.bootIdentity != m.bootIdentity || r.bootIdentity.Session != session {
				t.Error("restore changed the boot identity")
			}
			if name, _ := q.sysctlValue("kern.hostname"); name != "before.local" {
				t.Error("restore lost the hostname")
			}
			r.bootIdentity.Hostname = "after.local"
			if sysGetentropy(q, []uint64{dataAddr, 256}) != 0 {
				t.Error("getentropy failed")
				return
			}
			current := q.read(dataAddr, 256)
			if bytes.Equal(previous, current) {
				t.Error("restores repeated the same entropy")
			}
			previous = bytes.Clone(current)
		}
	})
}
