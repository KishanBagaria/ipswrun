package emulator

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestRecordFlags(t *testing.T) {
	dir := t.TempDir()
	mount := Mount{Guest: "/Library", Host: dir, Record: filepath.Join(t.TempDir(), "filled")}
	open := func() (*Machine, *mounted) {
		mounts, err := openMounts([]Mount{mount})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeMounts(mounts) })
		m := &Machine{mounts: mounts, flags: map[hostFile]uint32{}, owners: map[hostFile]Owner{}, said: map[hostFile]uint16{}}
		m.claim(&mounts[0])
		return m, &mounts[0]
	}
	const rel = "dir\twith\ncontrols"
	file := filepath.Join(dir, rel)
	if err := os.WriteFile(file, []byte("contents"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rel, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(file, &st); err != nil {
		t.Fatal(err)
	}
	id := hostFileOf(&st)
	m, mt := open()
	m.inherit(mt, rel, &Inode{Flags: flagCompressed, Mode: 0400})
	m.recordOwner(target{root: mt.root, rel: "alias"}, id)
	p := &Process{m: m}
	if errno := p.chflags("/Library/link", id, flagCompressed|1, nil); errno != 0 {
		t.Fatal(errno)
	}
	if err := mt.compact(); err != nil {
		t.Fatal(err)
	}
	m, mt = open()
	if m.flags[id] != flagCompressed|1 || m.said[id] != 0400 || mt.kept[rel].flags != flagCompressed|1 || mt.kept["alias"].flags != flagCompressed|1 {
		t.Fatalf("restored %+v", mt.kept)
	}
	if _, ok := mt.kept["link"]; ok {
		t.Fatal("recorded target flags on a symlink")
	}
	f, err := os.OpenFile(file, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m.openedForWrite("/Library/link", int(f.Fd()))
	m, mt = open()
	if m.flags[id] != 1 || mt.kept[rel].flags != 1 || mt.kept["alias"].flags != 1 {
		t.Fatalf("writable open: %+v", mt.kept)
	}
	p.m = m
	if errno := p.chflags("/Library/alias", id, 0, nil); errno != 0 {
		t.Fatal(errno)
	}
	m, mt = open()
	if m.flags[id] != 0 || mt.kept[rel].flags != 0 || mt.kept["alias"].flags != 0 {
		t.Fatal("an alias resurrected cleared flags")
	}
	// A descriptor referring to a renamed inode must not mark its replacement.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	m.flags[id] = 8
	m.recordFlags("/Library/"+rel, id)
	m, mt = open()
	if _, ok := mt.kept[rel]; ok || m.flags[id] != 8 {
		t.Fatalf("replacement or survivor: %+v", mt.kept)
	}
}

func TestRecordFlagsThroughDirectoryLink(t *testing.T) {
	dir := t.TempDir()
	mount := Mount{Guest: "/Library", Host: dir, Record: filepath.Join(t.TempDir(), "filled")}
	if err := os.Mkdir(filepath.Join(dir, "real"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "real/file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(file, &st); err != nil {
		t.Fatal(err)
	}
	id := hostFileOf(&st)
	mounts, err := openMounts([]Mount{mount})
	if err != nil {
		t.Fatal(err)
	}
	m := &Machine{mounts: mounts, flags: map[hostFile]uint32{id: 8}}
	m.recordFlags("/Library/real/file", id)
	delete(m.flags, id)
	m.recordFlags("/Library/link/file", id)
	closeMounts(mounts)
	if err := os.Remove(filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	m.mounts, err = openMounts([]Mount{mount})
	if err != nil {
		t.Fatal(err)
	}
	defer closeMounts(m.mounts)
	m.claim(&m.mounts[0])
	if m.flags[id] != 0 {
		t.Fatal("cleared flags returned after directory link removal")
	}
}
