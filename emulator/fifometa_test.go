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
	if n < 0 {
		t.Fatalf("open %d", n)
	}
	id := p.fds[uint64(n)].(*pipeFD).pipe.named
	m.xattrs[id] = map[string][]byte{"test.fifo": []byte("one")}
	if p.doUnlink(path, false) != 0 {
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
	attrs, errno := after.xattrTarget(0, n, 0, 4)
	if errno != 0 || string(attrs.attrs["test.fifo"]) != "one" {
		t.Fatalf("restored xattrs: %v, errno %d", attrs.attrs, errno)
	}
	attrs.attrs["test.fifo"][0] = 'X'
	if got := p.fds[uint64(n)].(*pipeFD).pipe.detachedAttrs["test.fifo"]; string(got) != "one" {
		t.Fatalf("shared xattr storage across snapshot: %q", got)
	}
	if r := sysFchmod(after, []uint64{uint64(n), 0610}); r != 0 {
		t.Fatalf("fchmod %d", r)
	}
	for proc, want := range map[*Process]uint16{p: 0600, after: 0610} {
		if len(proc.m.fifoPipes) != 0 || len(proc.m.fifos) != 0 {
			t.Fatal("unlinked FIFO still reachable by backing inode")
		}
		// Simulate immediate reuse of the host inode by a new FIFO.
		old := proc.fds[uint64(n)].(*pipeFD).pipe
		next := proc.openFifo(old.named, 0644, 2, path)
		if next < 0 || proc.fds[uint64(next)].(*pipeFD).pipe == old {
			t.Fatal("reused inode reopened the detached FIFO")
		}
		b, errno := proc.fstatOf(uint64(n))
		if errno != 0 || le.Uint16(b[4:])&07777 != want || le.Uint16(b[6:]) != 0 || le.Uint64(b[8:]) == 0 {
			t.Fatalf("expected detached FIFO mode %o, got %x errno %d", want, b, errno)
		}
		proc.closeFD(uint64(n))
		if proc.m.fifoPipes[old.named] != proc.fds[uint64(next)].(*pipeFD).pipe {
			t.Fatal("closing the detached FIFO removed its replacement")
		}
	}
}

func TestFIFOUnseenHardlink(t *testing.T) {
	_, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	const path = "/var/mobile/test/fifo"
	if r := p.doMkfifo(path, 0600); r != 0 {
		t.Fatalf("mkfifo %d", r)
	}
	n := p.doOpen(path, 2, 0)
	if n < 0 {
		t.Fatalf("open %d", n)
	}
	original, ok := p.writableTarget(path)
	if !ok {
		t.Fatal("no writable target")
	}
	if err := original.root.Link(original.rel, "other"); err != nil {
		t.Fatal(err)
	}
	if p.doUnlink(path, false) != 0 || p.doMkfifo(path, 0600) != 0 {
		t.Fatal("replace FIFO")
	}
	if errno := sysFchmod(p, []uint64{uint64(n), 0640}); errno != 0 {
		t.Fatalf("fchmod %d", errno)
	}
	for name, mode := range map[string]uint16{path: 0600, "/var/mobile/test/other": 0640} {
		b, errno := p.statOf(name, true)
		if errno != 0 || le.Uint16(b[4:])&07777 != mode {
			t.Fatalf("%s: got %x errno %d, want %o", name, b, errno, mode)
		}
	}
}

// Another's FIFO is given a mode by descriptor by one its list lets write its security, as by
// its name, before and after it is unlinked, and by no one else (EPERM), as measured of fchmod
// on macOS 27.2.
func TestFIFOChmodByList(t *testing.T) {
	_, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	const path = "/var/mobile/test/fifo"
	if r := p.doMkfifo(path, 0600); r != 0 {
		t.Fatalf("mkfifo %d", r)
	}
	n := p.doOpen(path, 2, 0)
	if n < 0 {
		t.Fatalf("open %d", n)
	}
	id := p.fds[uint64(n)].(*pipeFD).pipe.named
	p.m.own(id, Owner{7, 8})
	p.uid = p.m.user.uid
	grant := &acl{entries: [][]byte{ace(groupPrefix, wellKnownEverybody, acePermit, rightWriteSecurity)}}
	for _, c := range []struct {
		what string
		list *acl
		want int64
	}{
		{"another's", nil, -ePERM},
		{"another's its list lets be given a mode", grant, 0},
	} {
		p.m.setACL(id, c.list)
		if r := sysFchmod(p, []uint64{uint64(n), 0640}); r != c.want {
			t.Errorf("%s: fchmod %d, want %d", c.what, r, c.want)
		}
	}
	p.uid = 0
	if p.doUnlink(path, false) != 0 {
		t.Fatal("unlink")
	}
	p.uid = p.m.user.uid
	if r := sysFchmod(p, []uint64{uint64(n), 0604}); r != 0 {
		t.Errorf("unlinked, with the list: fchmod %d", r)
	}
	p.fds[uint64(n)].(*pipeFD).pipe.detachedEntries = nil
	if r := sysFchmod(p, []uint64{uint64(n), 0600}); r != -ePERM {
		t.Errorf("unlinked, with no list: fchmod %d, want EPERM", r)
	}
	if b, errno := p.fstatOf(uint64(n)); errno != 0 || le.Uint16(b[4:])&07777 != 0604 {
		t.Errorf("unlinked FIFO's mode %o (errno %d), want 604", le.Uint16(b[4:])&07777, errno)
	}
}
