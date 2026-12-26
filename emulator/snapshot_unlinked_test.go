package emulator

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func unlinkedConfig(t *testing.T, backend Backend) SnapshotRunConfig {
	t.Helper()
	cfg := SnapshotRunConfig{Backend: backend, Unicorn: testUnicornForBackend(t, backend), Cache: &dyldcache.Cache{}, Home: t.TempDir(), Data: t.TempDir()}
	cfg.Mounts = []Mount{{Guest: "/var/mobile/test", Host: cfg.Data, Data: true}}
	return cfg
}

func TestSnapshotUnlinked(t *testing.T) {
	t.Run("unicorn", func(t *testing.T) { testSnapshotUnlinked(t, BackendUnicorn) })
	if backend := NativeBackend(); backend != "" && vmSetup() == nil {
		t.Run(string(backend), func(t *testing.T) { testSnapshotUnlinked(t, backend) })
	}
}

func testSnapshotUnlinked(t *testing.T, backend Backend) {
	data := t.TempDir()
	m, p := setupTestProcessBacked(t, backend, t.TempDir(), data, "")
	const dir = "/var/mobile/test/"
	open := func(path string, flags uint64) uint64 {
		t.Helper()
		n := p.doOpen(dir+path, flags, 0600)
		if n < 0 {
			t.Fatalf("open %s: %d", path, n)
		}
		return uint64(n)
	}
	var writer, reader, dup, mapped, addr, alone uint64
	var times [4]int64
	onMain(func() {
		writer = open("file", 1|oCreate|flagAppend)
		reader = open("file", 0)
		copy := sysDup(p, []uint64{reader})
		if copy < 0 || p.sysWrite(writer, []byte("abc")) != 3 || sysLseek(p, []uint64{reader, 1, 0}) != 1 {
			t.Fatal("set up offsets")
		}
		dup = uint64(copy)
		if p.doUnlink(dir+"file", false) != 0 {
			t.Fatal("unlink")
		}
		if err := os.WriteFile(filepath.Join(data, "file"), []byte("other"), 0600); err != nil {
			t.Fatal(err)
		}

		// Both a file still open and one held only by its pager.
		for _, name := range []string{"mapped", "alone"} {
			fd := open(name, 2|oCreate)
			if p.sysWrite(fd, []byte("a")) != 1 {
				t.Fatal("write")
			}
			at := sysMmap(p, []uint64{0, pageSize, protRead | protWrite, mapShared, fd, 0})
			if at < 0 || p.doUnlink(dir+name, false) != 0 {
				t.Fatalf("%s: mmap %d or unlink", name, at)
			}
			p.write(uint64(at), []byte("b"))
			if name == "alone" {
				p.closeFD(fd)
				alone = uint64(at)
				continue
			}
			mapped, addr = fd, uint64(at)
			info, err := p.describeFD(p.fds[fd])
			if err != 0 {
				t.Fatalf("stat: %d", err)
			}
			times = info.times
		}
	})

	snap, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	if got := len(snap.state.UnlinkedFiles); got != 3 {
		t.Fatalf("saved %d unlinked files", got)
	}
	path := filepath.Join(t.TempDir(), "snapshot")
	if err := snap.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadSnapshot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Close()
	for _, s := range []*Snapshot{loaded, snap} {
		restored, err := s.Instantiate(unlinkedConfig(t, backend))
		if err != nil {
			t.Fatal(err)
		}
		defer onMain(restored.Close)
		q := restored.Main()
		onMain(func() {
			read := func(fd uint64, want string) {
				t.Helper()
				n := sysRead(q, []uint64{fd, dataAddr, uint64(len(want))})
				if n != int64(len(want)) || string(q.read(dataAddr, uint64(n))) != want {
					t.Fatalf("read %d: %d bytes, want %q", fd, n, want)
				}
			}
			for fd, mode := range map[uint64]uint64{reader: 0, dup: 0, writer: 1, mapped: 2} {
				f := q.fds[fd].(*hostFileFD)
				var st syscall.Stat_t
				if err := syscall.Fstat(f.host, &st); err != nil || st.Nlink != 0 || f.accessMode() != mode || st.Mode&0777 != 0600 {
					t.Fatalf("fd %d: links %d access %d mode %o err %v", fd, st.Nlink, f.accessMode(), st.Mode, err)
				}
			}
			read(reader, "b")
			read(dup, "c")
			if sysLseek(q, []uint64{writer, 0, 0}) != 0 || q.sysWrite(writer, []byte("d")) != 1 {
				t.Fatal("append")
			}
			read(reader, "d")
			other := q.doOpen(dir+"file", 0, 0)
			if other < 0 {
				t.Fatal("open replacement")
			}
			read(uint64(other), "other")

			info, r := q.describeFD(q.fds[mapped])
			if r != 0 || info.times[1] != times[1] || info.times[2] != times[2] {
				t.Fatalf("restored times %v want %v errno %d", info.times, times, r)
			}
			for _, at := range []uint64{addr, alone} {
				if string(q.read(at, 1)) != "b" {
					t.Fatal("lost mapped store")
				}
				q.write(at, []byte("c"))
				if sysMsync(q, []uint64{at, 1, 16}) != 0 {
					t.Fatal("sync restored mapping")
				}
			}
			if sysLseek(q, []uint64{mapped, 0, 0}) != 0 {
				t.Fatal("seek")
			}
			read(mapped, "c")
		})
		if next, err := restored.Snapshot(); err != nil {
			t.Fatalf("second snapshot: %v", err)
		} else {
			next.Close()
		}
	}
}

// The private reader may preserve bytes for a future snapshot. It must
// neither make the writer readable nor keep detached metadata after close.
func TestSnapshotUnlinkedWriter(t *testing.T) {
	for _, how := range []string{"unlink", "replace"} {
		t.Run(how, func(t *testing.T) {
			const path = "/var/mobile/test/write"
			dir := t.TempDir()
			m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), dir, "")
			n := p.doOpen(path, oCreate|1, 0600)
			if n < 0 || p.sysWrite(uint64(n), []byte("abc")) != 3 {
				t.Fatal("create")
			}
			fd := uint64(n)
			id, _ := p.fds[fd].(*hostFileFD).identity()
			m.xattrs[id] = map[string][]byte{"org.example.test": []byte("attr")}
			m.flags[id] = 1
			if how == "replace" {
				if err := os.WriteFile(filepath.Join(dir, "new"), []byte("new"), 0600); err != nil {
					t.Fatal(err)
				}
				if r := p.doRename("/var/mobile/test/new", path); r != 0 {
					t.Fatalf("rename: %d", r)
				}
			} else if r := p.doUnlink(path, false); r != 0 {
				t.Fatalf("unlink: %d", r)
			}
			check := func(p *Process, want string) {
				t.Helper()
				f := p.fds[fd].(*hostFileFD)
				key, errno := f.identity()
				if errno != 0 || string(p.m.xattrs[key]["org.example.test"]) != "attr" || p.m.flags[key] != 1 {
					t.Fatal("lost metadata")
				}
				if sysPread(p, []uint64{fd, dataAddr, 1, 0}) != -eBADF {
					t.Fatal("guest read from write-only open")
				}
				o := p.m.openRegular[key]
				if o == nil || o.reader == nil {
					t.Fatal("no reader")
				}
				raw := make([]byte, len(want))
				if _, err := o.reader.ReadAt(raw, 0); err != nil || string(raw) != want {
					t.Fatalf("saved bytes: %q %v", raw, err)
				}
			}
			check(p, "abc")
			for _, want := range []string{"abcd", "abcdd"} {
				if p.sysWrite(fd, []byte("d")) != 1 {
					t.Fatal("append to unlinked file")
				}
				s, err := p.m.Snapshot()
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				hf := p.fds[fd].(*hostFileFD)
				key, _ := hf.identity()
				reader := p.m.openRegular[key].reader
				p.closeFD(fd)
				if p.m.openRegular[key] != nil || p.m.flags[key] != 0 || p.m.xattrs[key] != nil {
					t.Fatal("kept detached metadata after last close")
				}
				if _, err := reader.Stat(); err == nil {
					t.Fatal("private reader left open")
				}
				next, err := s.Instantiate(unlinkedConfig(t, BackendUnicorn))
				if err != nil {
					t.Fatal(err)
				}
				defer onMain(next.Close)
				p = next.Main()
				check(p, want)
			}
		})
	}
}

func TestSnapshotLegacyUnlinkedMapping(t *testing.T) {
	const file = "/var/mobile/test/old"
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	n := p.doOpen(file, oCreate|2, 0600)
	if n < 0 || p.sysWrite(uint64(n), []byte("a")) != 1 {
		t.Fatal("create")
	}
	addr := sysMmap(p, []uint64{0, pageSize, protRead | protWrite, mapShared, uint64(n), 0})
	if addr < 0 || p.doUnlink(file, false) != 0 {
		t.Fatal("map or unlink")
	}
	p.write(uint64(addr), []byte("b"))
	p.closeFD(uint64(n))
	s, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// The old format recorded only the pager shadow.
	s.state.UnlinkedFiles = nil
	for i, want := range []byte{'b', 'c'} {
		next, err := s.Instantiate(unlinkedConfig(t, BackendUnicorn))
		if err != nil {
			t.Fatal(err)
		}
		defer onMain(next.Close)
		q := next.Main()
		if got := q.read(uint64(addr), 1)[0]; got != want {
			t.Fatalf("round %d: got %c, want %c", i, got, want)
		}
		if i == 0 {
			q.write(uint64(addr), []byte("c"))
			fd := q.doOpen(file, oCreate|2, 0600)
			if fd < 0 || q.sysWrite(uint64(fd), []byte("new")) != 3 || q.doUnlink(file, false) != 0 {
				t.Fatal("new anonymous file")
			}
			s, err = next.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if len(s.state.UnlinkedFiles) != 2 {
				t.Fatal("did not preserve both anonymous files")
			}
		}
	}
}

func TestSnapshotLegacyUnlinkedFD(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	const name = "/var/mobile/test/legacy"
	n := p.doOpen(name, oCreate|1, 0600)
	if n < 0 || p.doUnlink(name, false) != 0 {
		t.Fatal("open or unlink")
	}
	s, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.state.UnlinkedFiles = nil
	var f *snapFD
	for i := range s.state.FDs {
		if s.state.FDs[i].HostKind == "unlinked" {
			f = &s.state.FDs[i]
		}
	}
	if f == nil {
		t.Fatal("no unlinked file")
	}
	f.UnlinkID, f.Unlinked, f.OpenMode = snapHostFile{}, []byte("old"), 0400
	if bad, err := s.Instantiate(unlinkedConfig(t, BackendUnicorn)); err == nil {
		bad.Close()
		t.Fatal("accepted unreadable legacy writer data")
	}
	f.Access, f.SeekPos = 0, 1
	restored, err := s.Instantiate(unlinkedConfig(t, BackendUnicorn))
	if err != nil {
		t.Fatal(err)
	}
	defer onMain(restored.Close)
	q := restored.Main()
	fd := uint64(n)
	var st syscall.Stat_t
	h := q.fds[fd].(*hostFileFD)
	if err := syscall.Fstat(h.host, &st); err != nil || st.Nlink != 0 || st.Mode&0777 != 0400 || h.accessMode() != 0 {
		t.Fatalf("stat: %+v, %v", st, err)
	}
	if sysRead(q, []uint64{fd, dataAddr, 2}) != 2 || string(q.read(dataAddr, 2)) != "ld" {
		t.Fatal("lost legacy bytes or offset")
	}
}

func TestSnapshotUnlinkAfterMappedClose(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	const name = "/var/mobile/test/held"
	n := p.doOpen(name, oCreate|2, 0600)
	if n < 0 || p.sysWrite(uint64(n), []byte("a")) != 1 {
		t.Fatal("create")
	}
	addr := sysMmap(p, []uint64{0, pageSize, protRead | protWrite, mapShared, uint64(n), 0})
	if addr < 0 {
		t.Fatalf("map: %d", addr)
	}
	f := p.fds[uint64(n)].(*hostFileFD)
	id, _ := f.identity()
	m.flags[id] = 1
	p.write(uint64(addr), []byte("b"))
	p.closeFD(uint64(n))
	s, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	restored, err := s.Instantiate(unlinkedConfig(t, BackendUnicorn))
	if err != nil {
		t.Fatal(err)
	}
	defer onMain(restored.Close)
	q := restored.Main()
	key := q.findRegion(uint64(addr)).shared.file.id
	if restored.flags[key] != 1 || q.doUnlink(name, false) != 0 || restored.flags[key] != 1 {
		t.Fatal("lost mapped vnode attributes at unlink")
	}
	if sysMunmap(q, []uint64{uint64(addr), pageSize}) != 0 {
		t.Fatal("unmap")
	}
	restored.flushDeferred()
	if restored.openRegular[key] != nil || restored.flags[key] != 0 {
		t.Fatal("kept attributes after unmap")
	}
}
