package emulator

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrebootStorage(t *testing.T) {
	base := t.TempDir()
	makeVolume := func(dir, lower string) Mount {
		t.Helper()
		mt, err := prebootMount(dir, lower)
		if err != nil {
			t.Fatal(err)
		}
		return mt
	}
	mt := makeVolume(base, "")
	_, p := newOverlayTestMachine(t, []Mount{mt})
	const child = preboot + "/temporary"
	onMain(func() {
		if p.volumeAt(child) != volumeOf(preboot) {
			t.Error("private backing lost Preboot identity")
		}
		if _, ok := p.writableTarget(cryptexLink + "/usr/lib"); ok {
			t.Error("SystemOS graft is writable")
		}
		p.uid, p.gid = 501, 20
		if r := p.doMkdir(child, 0o705); r != -eACCES {
			t.Errorf("unprivileged mkdir = %d", r)
		}
		p.uid, p.gid = 0, 0
		if r := p.doMkdir(child, 0o705); r != 0 {
			t.Errorf("mkdir = %d", r)
		}
		if r := p.doRename(child, GuestHome+"/moved"); r != -eXDEV {
			t.Errorf("rename to Data = %d", r)
		}
	})
	clone := t.TempDir()
	if err := CloneDataDir(base, clone); err != nil {
		t.Fatal(err)
	}
	for _, copy := range []Mount{makeVolume(clone, ""), makeVolume(t.TempDir(), base)} {
		_, q := newOverlayTestMachine(t, []Mount{copy})
		onMain(func() {
			_, info, errno := q.describePath("stat", child, true)
			if errno != 0 || q.m.ownerOf(info) != (Owner{}) || info.mode&0o777 != 0o705 {
				t.Errorf("restored child: errno %d owner %+v mode %#o", errno, q.m.ownerOf(info), info.mode)
			}
			if r := q.doUnlink(child, true); r != 0 {
				t.Errorf("remove directory = %d", r)
			}
		})
	}
	if _, err := os.Stat(filepath.Join(mt.Host, "temporary")); err != nil {
		t.Errorf("base changed: %v", err)
	}
}

func TestPrebootSnapshot(t *testing.T) {
	mt, err := prebootMount(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	m, p := newOverlayTestMachine(t, []Mount{mt})
	onMain(func() {
		m.hasMain = true
		const child = preboot + "/saved"
		if r := p.doMkdir(child, 0o705); r != 0 {
			t.Errorf("mkdir = %d", r)
			return
		}
		s, err := m.Snapshot()
		if err != nil {
			t.Error(err)
			return
		}
		defer s.Close()
		restored, err := s.Instantiate(SnapshotRunConfig{Backend: m.backend, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache})
		if err != nil {
			t.Error(err)
			return
		}
		defer restored.Close()
		q := restored.Main()
		_, info, errno := q.describePath("stat", child, true)
		if errno != 0 || q.volumeAt(child) != volumeOf(preboot) || info.mode&0o777 != 0o705 || restored.ownerOf(info) != (Owner{}) {
			t.Errorf("restored child: errno %d mode %#o volume %+v", errno, info.mode, q.volumeAt(child))
		}
		if _, ok := q.writableTarget(cryptexLink + "/usr/lib"); ok {
			t.Error("restored SystemOS graft is writable")
		}
		if r := q.doMkdir(preboot+"/new", 0o705); r != 0 {
			t.Errorf("restored mkdir = %d", r)
		}
	})
}

func TestPrebootNestedMount(t *testing.T) {
	mt, err := prebootMount(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	custom := Mount{Guest: preboot + "/custom", Host: t.TempDir()}
	_, p := newOverlayTestMachine(t, []Mount{custom, mt})
	onMain(func() {
		if root, ok := p.writableTarget(preboot); !ok || !root.mt.isPreboot() {
			t.Error("nested mount hides Preboot root")
		}
		if child, ok := p.writableTarget(custom.Guest); !ok || child.mt.guest != custom.Guest {
			t.Error("Preboot hides nested mount")
		}
	})
}

func TestPrebootBackingPath(t *testing.T) {
	host, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(host, "volume")); err != nil {
		t.Fatal(err)
	}
	if _, err := prebootMount(host, ""); err == nil {
		t.Fatal("followed volume symlink outside the data directory")
	}
}
