package emulator

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestRecordOwners: the record of a kept volume says a file's owner and mode as they were last,
// forgets what is no longer there, and is written again once it is mostly of such.
func TestRecordOwners(t *testing.T) {
	dir, record := t.TempDir(), filepath.Join(t.TempDir(), "record")
	open := func() (*Machine, *mounted) {
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { root.Close() })
		mt := mounted{guest: "/private/var", root: root}
		if err := mt.openRecord(record); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { mt.record.Close() })
		m := &Machine{user: user{uid: 501, gid: 20}, mounts: []mounted{mt}, owners: map[hostFile]Owner{}, said: map[hostFile]uint16{}}
		m.claim(&m.mounts[0])
		return m, &m.mounts[0]
	}
	file := func(mt *mounted, rel string) (target, hostFile) {
		var st syscall.Stat_t
		if err := statInRoot(mt.root, rel, false, &st); err != nil {
			t.Fatal(err)
		}
		return target{root: mt.root, rel: rel}, hostFileOf(&st)
	}
	if err := os.WriteFile(filepath.Join(dir, "f"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	m, mt := open()
	tf, id := file(mt, "f")
	m.said[id] = 0o400
	m.own(id, Owner{0, 0})
	m.recordOwner(tf, id)
	delete(m.said, id) // a chmod the host's file says by itself
	m.modeChanged(tf, id)

	m, mt = open()
	_, id = file(mt, "f")
	if _, said := m.said[id]; said || m.owned(id) != (Owner{0, 0}) {
		t.Fatalf("after a chmod: said %v, owner %+v; want no mode said and root's", said, m.owned(id))
	}
	// Files made and removed by another user, as a daemon's temporary files are.
	for i := 0; i < compactAbove+10; i++ {
		os.WriteFile(filepath.Join(dir, "t"), nil, 0o644)
		tt, tid := file(mt, "t")
		m.own(tid, Owner{0, 0})
		m.recordOwner(tt, tid)
		os.Remove(filepath.Join(dir, "t"))
	}
	m, mt = open()
	text, _ := os.ReadFile(record)
	if n := strings.Count(string(text), ownerLine+"\t"); n != 1 || len(mt.kept) != 1 {
		t.Fatalf("the record has %d lines of owners and %d kept, want 1 of each:\n%.300s", n, len(mt.kept), text)
	}
	_, id = file(mt, "f")
	m.own(id, Owner{501, 20}) // given back
	tf, _ = file(mt, "f")
	m.recordOwner(tf, id)
	_, mt = open()
	if len(mt.kept) != 0 {
		t.Fatalf("a file given back to the user is still kept: %+v", mt.kept)
	}
}

// TestRecordMoved: the record follows a file, and what is under a directory, to another name,
// so that the next run says the owner it had.
func TestRecordMoved(t *testing.T) {
	dir, record := t.TempDir(), filepath.Join(t.TempDir(), "record")
	open := func() (*Machine, *mounted) {
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { root.Close() })
		mt := mounted{guest: "/private", root: root}
		if err := mt.openRecord(record); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { mt.record.Close() })
		m := &Machine{user: user{uid: 501, gid: 20}, mounts: []mounted{mt}, owners: map[hostFile]Owner{}, said: map[hostFile]uint16{}}
		m.claim(&m.mounts[0])
		return m, &m.mounts[0]
	}
	owner := func(m *Machine, mt *mounted, rel string) Owner {
		var st syscall.Stat_t
		if err := statInRoot(mt.root, rel, false, &st); err != nil {
			t.Fatal(err)
		}
		return m.owned(hostFileOf(&st))
	}
	if err := os.MkdirAll(filepath.Join(dir, "temp/in"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "temporary"), 0o755); err != nil { // a name that only begins as the moved one does
		t.Fatal(err)
	}
	m, mt := open()
	for _, rel := range []string{"temp", "temp/in", "temporary"} {
		var st syscall.Stat_t
		if err := statInRoot(mt.root, rel, false, &st); err != nil {
			t.Fatal(err)
		}
		m.own(hostFileOf(&st), Owner{88, 88})
		m.recordOwner(target{root: mt.root, rel: rel}, hostFileOf(&st))
	}
	p := &Process{m: m}
	if errno := p.renameHost(target{root: mt.root, rel: "temp"}, target{root: mt.root, rel: "kept"}); errno != 0 {
		t.Fatalf("rename: %d", errno)
	}

	m, mt = open()
	for _, rel := range []string{"kept", "kept/in", "temporary"} {
		if got := owner(m, mt, rel); got != (Owner{88, 88}) {
			t.Errorf("%s in the next run is %+v's; want the user's it was made by", rel, got)
		}
	}
	if _, has := mt.kept["temp"]; has {
		t.Error("the record still says something of the name the directory had")
	}
}
