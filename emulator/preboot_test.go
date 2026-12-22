package emulator

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/KishanBagaria/ipswrun/rangefs"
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
		if _, ok := p.writableTarget(appCryptexLink + "/System/Applications"); ok {
			t.Error("App graft is writable")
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
	if err := os.Symlink(outside, filepath.Join(host, prebootDir)); err != nil {
		t.Fatal(err)
	}
	if _, err := prebootMount(host, ""); err == nil {
		t.Fatal("followed preboot symlink outside the data directory")
	}
}

// Preboot is beside the data volume's folder, not in it; a data directory of an earlier build,
// which kept it in the volume's folder, has it moved there with the same files.
func TestPrebootBesideDataVolume(t *testing.T) {
	host := t.TempDir()
	old := filepath.Join(host, oldPrebootDir)
	if err := os.MkdirAll(filepath.Join(host, "volume", "System", "Library"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(old, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "made"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(filepath.Join(old, "made"))
	if err != nil {
		t.Fatal(err)
	}
	mt, err := prebootMount(host, "")
	if err != nil {
		t.Fatal(err)
	}
	if mt.Host != filepath.Join(host, prebootDir) {
		t.Errorf("Preboot is kept at %s", mt.Host)
	}
	after, err := os.Stat(filepath.Join(mt.Host, "made"))
	if err != nil || !os.SameFile(before, after) {
		t.Errorf("an earlier build's Preboot file was not moved: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(host, "volume", "System", "Volumes")); !os.IsNotExist(err) {
		t.Errorf("the data volume's folder still has System/Volumes: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(host, "volume", "System", "Library")); err != nil {
		t.Errorf("the data volume's System/Library went with it: %v", err)
	}
	// A base of an earlier build is read where it has Preboot, and not changed.
	lower := t.TempDir()
	if err := os.MkdirAll(filepath.Join(lower, oldPrebootDir), 0o755); err != nil {
		t.Fatal(err)
	}
	over, err := prebootMount(t.TempDir(), lower)
	if err != nil || over.Base != filepath.Join(lower, oldPrebootDir) {
		t.Errorf("Preboot of an earlier build's base: %s, %v", over.Base, err)
	}
}

// The cryptexes' paths are their images' (Safari is in the App cryptex's), however they are named.
func TestGraftPaths(t *testing.T) {
	for _, c := range []struct{ path, vol, rel string }{
		{grafted("/System/Cryptexes/App/System/Applications/Safari.app"), rangefs.AppOS, "/System/Applications/Safari.app"},
		{appCryptex, rangefs.AppOS, "/"},
		{canonical("/System/Cryptexes/OS/usr/lib"), rangefs.SystemOS, "/usr/lib"},
		{"/System/Cryptexes/Apps", rangefs.FileSystem, "/System/Cryptexes/Apps"},
		{"/Applications/Safari.app", rangefs.FileSystem, "/Applications/Safari.app"},
	} {
		if vol, rel := imagePath(c.path); vol != c.vol || rel != c.rel {
			t.Errorf("imagePath(%s) = %s:%s, want %s:%s", c.path, vol, rel, c.vol, c.rel)
		}
	}
	// Each cryptex's objects lock apart from the other's, the system volume's and a disk's node.
	ids := map[uint64]bool{lockDisk: true}
	for _, inode := range []Inode{{ObjectID: 1}, {ObjectID: 1, Cryptex: true}, {ObjectID: 1, Cryptex: true, App: true}} {
		id, _ := inode.lockID()
		if ids[id.dev] {
			t.Errorf("lock namespace of %+v is another's", inode)
		}
		ids[id.dev] = true
	}
}
