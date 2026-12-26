package emulator

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func newOverlayTestMachine(t *testing.T, mounts []Mount) (*Machine, *Process) {
	t.Helper()
	unicornPathStr := os.Getenv("IPSWRUN_UNICORN")
	if unicornPathStr == "" {
		if base, err := os.UserCacheDir(); err == nil {
			wantHash := unicornBuilds[runtime.GOOS+"/"+runtime.GOARCH].librarySHA256
			for _, dir := range []string{filepath.Join(base, "ipswrun", "cache"), filepath.Join(base, "ipswrun")} {
				candidate := unicornPath(dir)
				if library, err := os.ReadFile(candidate); err == nil && sha256Hex(library) == wantHash {
					unicornPathStr = candidate
					break
				}
			}
			if unicornPathStr == "" {
				unicornPathStr = unicornPath(filepath.Join(base, "ipswrun"))
			}
		}
	}
	home := t.TempDir()
	cfg := Config{
		Unicorn: unicornPathStr,
		Cache:   &dyldcache.Cache{Platform: dyldcache.MacOS},
		Home:    home,
		Mounts:  mounts,
		Dyld:    le32(0xFEEDFACF, cpuARM64, 0, 0, 0, 0, 0, 0),
	}
	var (
		m   *Machine
		p   *Process
		err error
	)
	onMain(func() {
		m, err = NewMachine(cfg)
		if err == nil {
			p, err = m.newProcess("/bin/test", nil, "/bin/test")
			if err == nil {
				p.uid, p.gid = 0, 0
				m.procs = append(m.procs, p)
			}
		}
	})
	if err != nil {
		t.Fatalf("newOverlayTestMachine: %v", err)
	}
	t.Cleanup(func() { onMain(m.Close) })
	return m, p
}

func TestOverlayCopyUpAndWhiteouts(t *testing.T) {
	baseDir := t.TempDir()
	upperDir := t.TempDir()

	if err := os.MkdirAll(filepath.Join(baseDir, "sub", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "hello.txt"), []byte("hello base"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "sub", "keep.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "sub", "nested", "old.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	m, p := newOverlayTestMachine(t, []Mount{{
		Guest: "/Library/OverlayTest",
		Host:  upperDir,
		Base:  baseDir,
		Data:  true,
	}})

	onMain(func() {
		// 1. Read-only open serves base directly without copying into upper.
		fd := p.doOpen("/Library/OverlayTest/hello.txt", 0, 0)
		if fd < 0 {
			t.Fatalf("open base RO failed: %d", fd)
		}
		buf := p.fdBytesForTest(uint64(fd), 32)
		if string(buf) != "hello base" {
			t.Fatalf("read RO = %q, want %q", buf, "hello base")
		}
		p.closeFD(uint64(fd))
		if _, err := os.Stat(filepath.Join(upperDir, "hello.txt")); err == nil {
			t.Fatalf("RO open unexpectedly copied hello.txt into upper")
		}

		// 2. Write open copies up to upper, modifies upper, and keeps base untouched.
		wfd := p.doOpen("/Library/OverlayTest/hello.txt", 2|0x400, 0) // O_RDWR | O_TRUNC
		if wfd < 0 {
			t.Fatalf("open O_RDWR|O_TRUNC failed: %d", wfd)
		}
		f := p.fds[uint64(wfd)].(*hostFileFD)
		if _, err := syscall.Write(f.host, []byte("updated upper")); err != nil {
			t.Fatal(err)
		}
		p.closeFD(uint64(wfd))

		upperData, err := os.ReadFile(filepath.Join(upperDir, "hello.txt"))
		if err != nil || string(upperData) != "updated upper" {
			t.Fatalf("upper data = %q (%v), want updated upper", upperData, err)
		}
		baseData, err := os.ReadFile(filepath.Join(baseDir, "hello.txt"))
		if err != nil || string(baseData) != "hello base" {
			t.Fatalf("base mutated! got %q (%v)", baseData, err)
		}

		// 3. O_RDONLY fd followed by fchmod copies up without mutating base mode.
		if _, idBase, errno := p.changeable("/Library/OverlayTest/sub/keep.txt", true); errno != 0 {
			t.Fatalf("changeable base failed: %d", errno)
		} else {
			m.own(idBase, Owner{UID: 502, GID: 20})
		}
		rfd := p.doOpen("/Library/OverlayTest/sub/keep.txt", 0, 0)
		if rfd < 0 {
			t.Fatalf("open sub/keep.txt failed: %d", rfd)
		}
		if r := sysFchmod(p, []uint64{uint64(rfd), 0o600}); r != 0 {
			t.Fatalf("sysFchmod = %d", r)
		}
		p.closeFD(uint64(rfd))
		if bfi, err := os.Stat(filepath.Join(baseDir, "sub", "keep.txt")); err != nil || bfi.Mode().Perm() != 0o644 {
			t.Fatalf("base mode mutated: %v (%v)", bfi.Mode().Perm(), err)
		}
		if _, idUpper, errno := p.changeable("/Library/OverlayTest/sub/keep.txt", true); errno != 0 || m.owned(idUpper).UID != 502 {
			t.Fatalf("owner not migrated on copy-up: errno=%d owner=%+v", errno, m.owned(idUpper))
		}

		// 4. Merged directory listing + rmdir ENOTEMPTY + whiteout + opaque dir on mkdir.
		mt := &p.mounts[0]
		if mt.guest != "/Library/OverlayTest" {
			mt = &p.mounts[1]
		}
		names, _, err := mt.readDir("sub", m.said)
		if err != nil {
			t.Fatalf("readDir(sub) err: %v", err)
		}
		slices.Sort(names)
		if !slices.Equal(names, []string{"keep.txt", "nested"}) {
			t.Fatalf("merged sub = %v", names)
		}

		// rmdir non-empty base dir must fail with ENOTEMPTY.
		if r := p.doUnlink("/Library/OverlayTest/sub/nested", true); r != hostErrno(syscall.ENOTEMPTY) {
			t.Fatalf("rmdir non-empty base dir = %d, want %d", r, hostErrno(syscall.ENOTEMPTY))
		}
		if r := p.doUnlink("/Library/OverlayTest/sub/nested/old.txt", false); r != 0 {
			t.Fatalf("unlink base file = %d", r)
		}
		const deleted = "/Library/OverlayTest/sub/nested/old.txt"
		for _, follow := range []bool{false, true} {
			if _, _, errno := p.describePath("stat", deleted, follow); errno != -eNOENT {
				t.Errorf("stat after unlink (follow %t) = %d", follow, errno)
			}
		}
		if r := p.doUnlink(deleted, false); r != -eNOENT {
			t.Errorf("second unlink = %d", r)
		}
		if r := p.doUnlink("/Library/OverlayTest/sub/nested", true); r != 0 {
			t.Fatalf("rmdir emptied base dir = %d", r)
		}
		// Re-creating sub/nested should make it opaque so base old.txt stays hidden if whiteout cleared.
		delete(mt.whiteouts, "sub/nested/old.txt")
		if r := p.doMkdir("/Library/OverlayTest/sub/nested", 0o755); r != 0 {
			t.Fatalf("mkdir replaced dir = %d", r)
		}
		if _, err := mt.lstat("sub/nested/old.txt"); err == nil {
			t.Fatalf("opaque replaced dir leaked base old.txt")
		}
		// Base old.txt must still exist intact on host.
		if _, err := os.Stat(filepath.Join(baseDir, "sub", "nested", "old.txt")); err != nil {
			t.Fatalf("base old.txt removed: %v", err)
		}

		// 5. Rename base directory across overlay into new location.
		if r := p.doRename("/Library/OverlayTest/sub", "/Library/OverlayTest/moved"); r != 0 {
			t.Fatalf("doRename base dir = %d", r)
		}
		if _, err := mt.lstat("sub"); err == nil {
			t.Fatalf("renamed base dir still visible at old path")
		}
		if data, err := mt.readFile("moved/keep.txt"); err != nil || string(data) != "keep" {
			t.Fatalf("moved/keep.txt = %q (%v)", data, err)
		}
		if _, err := os.Stat(filepath.Join(baseDir, "sub", "keep.txt")); err != nil {
			t.Fatalf("rename mutated baseDir/sub: %v", err)
		}
	})
}

func TestOverlayDeferredTemplateAndCloneDataDir(t *testing.T) {
	baseData := t.TempDir()
	volDir := filepath.Join(baseData, "volume", "Library")
	if err := os.MkdirAll(volDir, 0o755); err != nil {
		t.Fatal(err)
	}
	placeholderPath := filepath.Join(volDir, "template.bin")
	f, err := os.OpenFile(placeholderPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(12); err != nil {
		t.Fatal(err)
	}
	var pSt syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &pSt); err != nil {
		t.Fatal(err)
	}
	f.Close()

	filledPath := filepath.Join(baseData, "filled")
	baseRec := strings.Join([]string{
		"/Library\t.",
		strings.Join([]string{ownerLine, "/Library", "0", "0", "-", strconvFormat(uint64(pSt.Ino)), "template.bin"}, "\t"),
		strings.Join([]string{deferredLine, "/Library", strconvFormat(uint64(pSt.Ino)), "template.bin"}, "\t"),
	}, "\n") + "\n"
	if err := os.WriteFile(filledPath, []byte(baseRec), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify CloneDataDir remaps inodes cleanly in filled.
	clonedData := filepath.Join(t.TempDir(), "cloned")
	if err := CloneDataDir(baseData, clonedData); err != nil {
		t.Fatalf("CloneDataDir: %v", err)
	}
	var cSt syscall.Stat_t
	if err := syscall.Stat(filepath.Join(clonedData, "volume", "Library", "template.bin"), &cSt); err != nil {
		t.Fatal(err)
	}
	clonedFilled, err := os.ReadFile(filepath.Join(clonedData, "filled"))
	if err != nil || !strings.Contains(string(clonedFilled), strconvFormat(uint64(cSt.Ino))) {
		t.Fatalf("cloned filled did not remap inode %d -> %d:\n%s", pSt.Ino, cSt.Ino, clonedFilled)
	}

	// Verify overlay materializes deferred base file into upper without touching baseData.
	upperData := t.TempDir()
	upperLib := filepath.Join(upperData, "volume", "Library")
	if err := os.MkdirAll(upperLib, 0o755); err != nil {
		t.Fatal(err)
	}
	m, p := newOverlayTestMachine(t, []Mount{{
		Guest:      "/Library",
		Host:       upperLib,
		Base:       volDir,
		Record:     filepath.Join(upperData, "filled"),
		BaseRecord: filledPath,
		Data:       true,
		Template: func(rel string) (TemplateEntry, error) {
			if rel == "template.bin" {
				return TemplateEntry{
					Size: 12,
					Read: func() ([]byte, error) { return []byte("hello tmpl!!"), nil },
				}, nil
			}
			return TemplateEntry{}, os.ErrNotExist
		},
	}})

	onMain(func() {
		// Opening for read triggers materialize into upper while preserving root owner from BaseRecord.
		rfd := p.doOpen("/Library/template.bin", 0, 0)
		if rfd < 0 {
			t.Fatalf("open deferred template = %d", rfd)
		}
		got := p.fdBytesForTest(uint64(rfd), 32)
		p.closeFD(uint64(rfd))
		if string(got) != "hello tmpl!!" {
			t.Fatalf("materialized content = %q, want %q", got, "hello tmpl!!")
		}
		baseBytes, err := os.ReadFile(placeholderPath)
		if err != nil || string(baseBytes) != strings.Repeat("\x00", 12) {
			t.Fatalf("base deferred placeholder modified: %x (%v)", baseBytes, err)
		}
		_, id, errno := p.changeable("/Library/template.bin", true)
		if errno != 0 || m.owned(id) != (Owner{0, 0}) {
			t.Fatalf("owner after materialize = %+v (errno=%d), want {0,0}", m.owned(id), errno)
		}
	})
}

func (p *Process) fdBytesForTest(fdn uint64, max int) []byte {
	f := p.fds[fdn].(*hostFileFD)
	buf := make([]byte, max)
	n, _ := syscall.Read(f.host, buf)
	return buf[:n]
}

func strconvFormat(v uint64) string {
	const digits = "0123456789"
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = digits[v%10]
		v /= 10
	}
	return string(buf[i:])
}

func TestWatchBaseSymlink(t *testing.T) {
	base, upper := t.TempDir(), t.TempDir()
	link := filepath.Join(base, "link")
	if err := os.Symlink("missing", link); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(link, &st); err != nil {
		t.Fatal(err)
	}
	_, p := newOverlayTestMachine(t, []Mount{{Guest: "/Library/OverlayTest", Host: upper, Base: base, Data: true}})
	onMain(func() {
		fd := p.doOpen("/Library/OverlayTest/link", 0x200000, 0) // O_SYMLINK
		if fd < 0 {
			t.Fatalf("open link: %d", fd)
		}
		defer p.closeFD(uint64(fd))
		w, errno := p.watchVnode(kevent{ident: uint64(fd), fflags: noteDelete})
		if errno != 0 || w == nil || w.file != hostFileOf(&st) {
			t.Fatalf("watch = %+v, errno = %d, want base link %v", w, errno, hostFileOf(&st))
		}
	})
}

// A descriptor of a base's file is put on the copy made when the file is first changed, and
// what it is known to be of (identity) is the copy from then on: a write through it to a file a
// watch was made of is not taken for a write to one that never was.
func TestIdentityAfterCopyUp(t *testing.T) {
	base, upper := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "f"), []byte("base"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, p := newOverlayTestMachine(t, []Mount{{Guest: "/Library/OverlayTest", Host: upper, Base: base, Data: true}})
	onMain(func() {
		r := p.doOpen("/Library/OverlayTest/f", 0, 0) // O_RDONLY: of the base's file
		if r < 0 {
			t.Fatalf("open to read: %d", r)
		}
		defer p.closeFD(uint64(r))
		hf := p.fds[uint64(r)].(*hostFileFD)
		before, errno := hf.identity()
		if errno != 0 {
			t.Fatal("no identity")
		}
		w := p.doOpen("/Library/OverlayTest/f", 2, 0) // O_RDWR: copied up
		if w < 0 {
			t.Fatalf("open to write: %d", w)
		}
		defer p.closeFD(uint64(w))
		var st syscall.Stat_t
		if err := syscall.Fstat(hf.host, &st); err != nil {
			t.Fatal(err)
		}
		if hostFileOf(&st) == before {
			t.Skip("the open to write did not copy the file up")
		}
		if after, _ := hf.identity(); after != hostFileOf(&st) {
			t.Errorf("identity after copy-up = %v, want %v (was %v)", after, hostFileOf(&st), before)
		}
	})
}

// What keeps an open file's identity, and what a private mapping of it is known by, follow the
// copy of a base's file made when it is first written.
func TestFileIDAndPrivateMappingAfterCopyUp(t *testing.T) {
	base, upper := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "f"), make([]byte, pageSize), 0o644); err != nil {
		t.Fatal(err)
	}
	_, p := newOverlayTestMachine(t, []Mount{{Guest: "/Library/OverlayTest", Host: upper, Base: base, Data: true}})
	onMain(func() {
		r := p.doOpen("/Library/OverlayTest/f", 0, 0)
		if r < 0 {
			t.Fatalf("open to read: %d", r)
		}
		defer p.closeFD(uint64(r))
		hf := p.fds[uint64(r)].(*hostFileFD)
		before, errno := hf.identity()
		if errno != 0 {
			t.Fatal("no file id")
		}
		mapped := sysMmap(p, []uint64{0, pageSize, protRead, 2, uint64(r), 0}) // MAP_PRIVATE
		if mapped < 0 {
			t.Fatalf("mmap private: %d", mapped)
		}
		if got := p.findRegion(uint64(mapped)).mapsFile; got != before {
			t.Fatalf("private mapping of %v, want %v", got, before)
		}
		w := p.doOpen("/Library/OverlayTest/f", 2, 0)
		if w < 0 {
			t.Fatalf("open to write: %d", w)
		}
		defer p.closeFD(uint64(w))
		now, _ := p.fds[uint64(w)].(*hostFileFD).identity()
		if now == before {
			t.Skip("the open to write did not copy the file up")
		}
		if got, _ := hf.identity(); got != now {
			t.Errorf("identity after copy-up = %v, want %v (was %v)", got, now, before)
		}
		if got := p.findRegion(uint64(mapped)).mapsFile; got != now {
			t.Errorf("private mapping after copy-up of %v, want %v", got, now)
		}
	})
}

// A chmod_extended or fchmod_extended that is refused copies no file of the base up.
func TestOverlayRefusedChmodExtended(t *testing.T) {
	baseDir, upperDir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "theirs"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, p := newOverlayTestMachine(t, []Mount{{Guest: "/Library/OverlayTest", Host: upperDir, Base: baseDir, Data: true}})
	onMain(func() {
		const path, none = dataAddr, uint64(kauthUIDNone)
		p.write(path, str("/Library/OverlayTest/theirs"))
		_, id, errno := p.changeable("/Library/OverlayTest/theirs", true)
		if errno != 0 {
			t.Fatalf("changeable %d", errno)
		}
		p.m.own(id, Owner{UID: 7, GID: 8})
		fd := p.doOpen("/Library/OverlayTest/theirs", 0, 0)
		if fd < 0 {
			t.Fatalf("open %d", fd)
		}
		p.uid = 501
		if got := p.result(t, "chmod_extended", path, none, none, 0o600, 0); got != -ePERM {
			t.Errorf("chmod_extended of another's = %d, want EPERM", got)
		}
		if got := p.result(t, "fchmod_extended", uint64(fd), none, none, 0o600, 0); got != -ePERM {
			t.Errorf("fchmod_extended of another's = %d, want EPERM", got)
		}
		if _, err := os.Lstat(filepath.Join(upperDir, "theirs")); err == nil {
			t.Errorf("a refused chmod_extended copied the file up")
		}
	})
}

// TestOverlayMakeUnderBaseLink makes things under links that only the base has, as those of an
// app's container to the home's own Library: what is missing past the link is ENOENT, by which
// Foundation makes what is above it first, and only what is no directory is ENOTDIR.
func TestOverlayMakeUnderBaseLink(t *testing.T) {
	baseDir, upperDir := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(baseDir, "box", "Data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(baseDir, "Mail"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for name, to := range map[string]string{"Mail": "../../Mail", "none": "../../none", "file": "../../file"} {
		if err := os.Symlink(to, filepath.Join(baseDir, "box", "Data", name)); err != nil {
			t.Fatal(err)
		}
	}
	_, p := newOverlayTestMachine(t, []Mount{{Guest: "/Library/OverlayTest", Host: upperDir, Base: baseDir, Data: true}})
	onMain(func() {
		for _, c := range []struct {
			name string
			want int64
		}{
			{"box/Data/Mail/V10/MailData", -eNOENT},
			{"box/Data/none/V10", -eNOENT},
			{"box/Data/none/V10/MailData", -eNOENT},
			{"box/Data/file/V10", -eNOTDIR},
			{"file/V10", -eNOTDIR},
			{"box/Data/Mail/V10", 0},
			{"box/Data/Mail/V10/MailData", 0},
		} {
			if got := p.doMkdir("/Library/OverlayTest/"+c.name, 0o755); got != c.want {
				t.Errorf("mkdir %s = %d, want %d", c.name, got, c.want)
			}
		}
		if got := p.doOpen("/Library/OverlayTest/box/Data/Mail/V11/file", 0x201, 0o644); got != -eNOENT { // O_WRONLY | O_CREAT
			t.Errorf("open of a file to make under what is missing = %d, want %d", got, -eNOENT)
		}
	})
	if _, err := os.Stat(filepath.Join(upperDir, "Mail", "V10", "MailData")); err != nil {
		t.Errorf("what was made past the link is not in the directory it leads to: %v", err)
	}
}

// TestOverlayLinkSteps reads through links whose text has steps up: each is from what is there
// before it, where that leads, and not from how the link is written.
func TestOverlayLinkSteps(t *testing.T) {
	baseDir, upperDir := t.TempDir(), t.TempDir()
	for _, dir := range []string{"real", "other/dir"} {
		if err := os.MkdirAll(filepath.Join(baseDir, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"real/file", "other/real"} {
		if err := os.WriteFile(filepath.Join(baseDir, file), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, to := range map[string]string{
		"plain": "real", "missing": "nothing/../real", "deep": "other/dir", "around": "deep/../dir/../../real",
		"astray": "deep/../real", "under": "real/file/../../real", "one": "two/x/../real", "two": "one/x/../real",
	} {
		if err := os.Symlink(to, filepath.Join(baseDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	_, p := newOverlayTestMachine(t, []Mount{{Guest: "/Library/OverlayTest", Host: upperDir, Base: baseDir, Data: true}})
	onMain(func() {
		for _, c := range []struct {
			name string
			want int64 // of the call, refused as bsd answers it
		}{
			{"plain", 0}, {"around", 0},
			{"missing", eNOENT},
			{"astray", eNOTDIR}, // other/real, a file
			{"under", eNOTDIR},
			{"one", eLOOP},
		} {
			p.pathWalk.reset()
			p.write(dataAddr, str("/Library/OverlayTest/"+c.name+"/file"))
			r, carry, stopped := p.trap(number(t, "open"), dataAddr, 0, 0)
			if stopped != "" || carry != (c.want != 0) || carry && int64(r) != c.want {
				t.Errorf("open %s/file = %d, failed %v, stopped %q; want %d", c.name, r, carry, stopped, c.want)
			}
			if c.want == 0 && !carry {
				if got := p.fds[r].(*hostFileFD).path; got != "/Library/OverlayTest/real/file" {
					t.Errorf("open %s/file is of %s", c.name, got)
				}
			}
		}
	})
}

// Queued rights are open descriptions even before they have numbers in
// the recipient. Copy-up must move the last references in the socket,
// preserve their common offset, and leave a separate open independent.
func TestQueuedRightsAfterCopyUp(t *testing.T) {
	base, upper := t.TempDir(), t.TempDir()
	original := filepath.Join(base, "file")
	if err := os.WriteFile(original, []byte("abcd"), 0600); err != nil {
		t.Fatal(err)
	}
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), upper, base)
	const name = "/var/mobile/test/file"
	n, independent := p.doOpen(name, 0, 0), p.doOpen(name, 0, 0)
	if n < 0 || independent < 0 || sysLseek(p, []uint64{uint64(n), 1, 0}) != 1 {
		t.Fatal("open or seek")
	}
	control := le32(20, levelSocket, rightsKind, uint32(n), uint32(n))
	queued, errno := p.internalizeRights(control, nil)
	if errno != 0 {
		t.Fatalf("queue: %d", errno)
	}
	p.closeFD(uint64(n))
	w := p.doOpen(name, 1, 0)
	if w < 0 || p.sysWrite(uint64(w), []byte("aBC")) != 3 {
		t.Fatal("copy up and write")
	}
	id, _ := p.fds[uint64(w)].(*hostFileFD).identity()
	m.flags[id] = 1
	if p.doUnlink(name, false) != 0 {
		t.Fatal("unlink")
	}
	p.closeFD(uint64(w))
	var op pipeOp
	if r := p.takeRights(&op, queued); r != 0 {
		t.Fatalf("receive: %d", r)
	}
	first := uint64(le.Uint32(op.beside[besideHeader:]))
	second := uint64(le.Uint32(op.beside[besideHeader+4:]))
	for i, fd := range []uint64{first, second, uint64(independent)} {
		f := p.fds[fd]
		got, err := p.describeFD(f)
		if err != 0 || got.links != 0 || got.flags != 1 || f.accessMode() != 0 {
			t.Fatalf("fd %d: links %d flags %d access %d err %d", fd, got.links, got.flags, f.accessMode(), err)
		}
		if sysRead(p, []uint64{fd, dataAddr, 1}) != 1 || p.read(dataAddr, 1)[0] != "BCa"[i] {
			t.Fatalf("stale data or wrong offset at %d", i)
		}
		p.closeFD(fd)
	}
	if m.openRegular[id] != nil || m.flags[id] != 0 {
		t.Fatal("file retained after all rights closed")
	}
	if data, err := os.ReadFile(original); err != nil || string(data) != "abcd" {
		t.Fatalf("base file: %q, %v", data, err)
	}
}
