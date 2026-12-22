package emulator

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func testFile(mode uint16) *attrContext {
	return &attrContext{fileInfo: fileInfo{mode: mode, size: 5000, ino: 77, mtime: fixedMtime}, p: &Process{}, path: "/Users/emu/dir/name.txt"}
}

// reference follows an attribute reference at off to the bytes it points at.
func reference(t *testing.T, buf []byte, off int) []byte {
	t.Helper()
	start := off + int(int32(le.Uint32(buf[off:])))
	end := start + int(le.Uint32(buf[off+4:]))
	if start < off+8 || end > len(buf) {
		t.Fatalf("reference at %d points at %d..%d of %d", off, start, end, len(buf))
	}
	return buf[start:end]
}

func TestPackAttrsLayout(t *testing.T) {
	// Returned set, name, object type, modification time and full path; a file's total size.
	want := [5]uint32{attrReturned | 0x1 | 0x8 | 0x400 | 0x8000000, 0, 0x2, 0x2, 0}
	out, ok := packAttrs(testFile(syscall.S_IFREG|0o644), want, 0)
	if !ok {
		t.Fatal("known attributes were refused")
	}
	if int(le.Uint32(out)) != len(out) || len(out)%4 != 0 {
		t.Fatalf("length field %d, buffer %d", le.Uint32(out), len(out))
	}
	// A file has no directory attributes, and says so.
	if got := le32(want[0], 0, 0, 0x2, 0); !bytes.Equal(out[4:24], got) {
		t.Fatalf("returned set % x, want % x", out[4:24], got)
	}
	if name := reference(t, out, 24); string(name) != "name.txt\x00" {
		t.Fatalf("name %q", name)
	}
	if kind := le.Uint32(out[32:]); kind != 1 {
		t.Fatalf("object type %d, want VREG", kind)
	}
	if sec := le.Uint64(out[36:]); sec != fixedMtime {
		t.Fatalf("modification time %d", sec)
	}
	if path := reference(t, out, 52); string(path) != "/Users/emu/dir/name.txt\x00" {
		t.Fatalf("path %q", path)
	}
	if size := le.Uint64(out[60:]); size != 5000 {
		t.Fatalf("total size %d", size)
	}
}

func TestPackAttrsDirectory(t *testing.T) {
	out, ok := packAttrs(testFile(syscall.S_IFDIR|0o755), [5]uint32{attrReturned | 0x8, 0, 0x1, 0x2, 0}, 0)
	if !ok {
		t.Fatal("known attributes were refused")
	}
	if got := le32(attrReturned|0x8, 0, 0x1, 0, 0); !bytes.Equal(out[4:24], got) {
		t.Fatalf("returned set % x, want % x", out[4:24], got)
	}
	if kind := le.Uint32(out[24:]); kind != 2 {
		t.Fatalf("object type %d, want VDIR", kind)
	}
}

// Finder info is something APFS has no value for: left out for a caller that asks what was
// returned, zeros for one that does not or that wants invalid attributes packed.
func TestPackAttrsAbsent(t *testing.T) {
	const finderInfo, devID = 0x4000, 0x2
	for _, c := range []struct {
		common  uint32
		options uint64
		size    int
	}{{attrReturned | finderInfo | devID, 0, 4 + 20 + 4}, {finderInfo | devID, 0, 4 + 32 + 4}, {attrReturned | finderInfo | devID, optPackInvalid, 4 + 20 + 32 + 4}} {
		out, ok := packAttrs(testFile(syscall.S_IFREG), [5]uint32{c.common}, c.options)
		if !ok || len(out) != c.size {
			t.Errorf("common %#x options %#x: %d bytes (ok %v), want %d", c.common, c.options, len(out), ok, c.size)
		}
	}
	// When FinderInfo is set, ATTR_CMN_RETURNED_ATTRS includes ATTR_CMN_FNDRINFO and its 32 bytes (measured on macOS 27.2.1).
	p := newProcess(t)
	hostPath := filepath.Join(p.m.cfg.Home, "fndr.txt")
	if err := os.WriteFile(hostPath, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	guestPath := "/Users/emu/fndr.txt"
	_, id, errno := p.changeable(guestPath, true)
	if errno != 0 {
		t.Fatalf("changeable(%q) errno=%d", guestPath, errno)
	}
	info := make([]byte, 32)
	copy(info, []byte("TEXTttxt"))
	if p.m.xattrs[id] == nil {
		p.m.xattrs[id] = map[string][]byte{}
	}
	p.m.xattrs[id]["com.apple.FinderInfo"] = info
	fc := &attrContext{fileInfo: fileInfo{mode: syscall.S_IFREG | 0o644}, p: p, path: guestPath}
	out, ok := packAttrs(fc, [5]uint32{attrReturned | finderInfo}, 0)
	if !ok || len(out) != 4+20+32 {
		t.Fatalf("set finderInfo with attrReturned: len=%d ok=%v, want 56", len(out), ok)
	}
	if got := le.Uint32(out[4:8]); got != attrReturned|finderInfo {
		t.Errorf("returned common = %#x, want %#x", got, attrReturned|finderInfo)
	}
	if !bytes.Equal(out[24:32], []byte("TEXTttxt")) {
		t.Errorf("finderInfo payload = %q, want TEXTttxt", out[24:32])
	}
}

func TestPackAttrsUnknown(t *testing.T) {
	if _, ok := packAttrs(testFile(syscall.S_IFREG), [5]uint32{0, 0, 0, 0x100, 0}, 0); ok { // ATTR_FILE_FORKLIST
		t.Fatal("an attribute the kernel refuses was accepted")
	}
	// The extended common attributes only exist when the option asks for them.
	if _, ok := packAttrs(testFile(syscall.S_IFREG), [5]uint32{0, 0, 0, 0, 0x10}, 0); ok {
		t.Fatal("fork attribute accepted without FSOPT_ATTR_CMN_EXTENDED")
	}
	if out, ok := packAttrs(testFile(syscall.S_IFREG), [5]uint32{0, 0, 0, 0, 0x10}, optCmnExt); !ok || le.Uint64(out[4:]) != 77 {
		t.Fatal("link id missing with FSOPT_ATTR_CMN_EXTENDED")
	}
}

func TestVolumes(t *testing.T) {
	root, pre := volumeOf("/Users/emu"), volumeOf(preboot+"/Cryptexes/OS")
	if root.dev == pre.dev || root.mount != "/" || pre.mount != preboot || volumeOf(preboot+"x").dev != root.dev {
		t.Fatalf("volumes %+v %+v", root, pre)
	}
}

func testMountsProcess(t *testing.T, exe string, mounts []Mount) *Process {
	t.Helper()
	opened, err := openMounts(mounts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeMounts(opened) })
	return &Process{
		m:       &Machine{clock: &clock{boot: time.Now()}}, // newClock needs the host library loaded
		mounts:  opened,
		cwd:     "/",
		exePath: exe,
		path:    GuestExe,
		fds:     map[uint64]fd{0: &stdioFile{host: 0}, 1: &stdioFile{host: 1}, 2: &stdioFile{host: 2}},
		inodes:  map[string]uint64{},
		cache:   &dyldcache.Cache{},
	}
}

// The guest can change what is under its home and nothing else that a host file backs.
func TestOnlyTheHomeCanBeChanged(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "guest")
	if err := os.WriteFile(exe, []byte("not run"), 0o666); err != nil {
		t.Fatal(err)
	}
	p := testMountsProcess(t, exe, []Mount{{Guest: GuestHome, Host: t.TempDir()}})
	if n := p.doOpen(GuestHome+"/file", 0x201, 0o644); n != 3 { // O_WRONLY|O_CREAT
		t.Fatalf("creating a file under the home: %d", n)
	}
	for name, errno := range map[string]int64{
		"open to truncate": p.doOpen(GuestExe, 0x401, 0), // O_WRONLY|O_TRUNC
		"unlink":           p.doUnlink(GuestExe, false),
		"rename over":      p.doRename(GuestHome+"/file", GuestExe),
		"rename away":      p.doRename(GuestExe, GuestHome+"/exe"),
		"unlink a device":  p.doUnlink("/dev/null", false),
	} {
		if errno >= 0 {
			t.Errorf("%s: %d, want an errno", name, errno)
		}
	}
	if data, err := os.ReadFile(exe); err != nil || string(data) != "not run" {
		t.Errorf("the guest executable is now %q (%v)", data, err)
	}
	if n := p.doOpen(GuestExe, 0, 0); n != 4 {
		t.Errorf("opening the guest executable to read: %d", n)
	}
	if errno := p.doRename(GuestHome+"/file", GuestHome+"/renamed"); errno != 0 {
		t.Errorf("rename under the home: %d", errno)
	}
}

// A mount is a second place the guest can change, and the directories on the way to it exist.
func TestMounts(t *testing.T) {
	host := t.TempDir()
	p := testMountsProcess(t, "", []Mount{{Guest: "/var/db/fpsd", Host: host}, {Guest: GuestHome, Host: t.TempDir()}})
	if errno := p.doMkdir("/var/db/fpsd/adi", 0o700); errno != 0 {
		t.Fatalf("mkdir under the mount: %d", errno)
	}
	if n := p.doOpen("/var/db/fpsd/adi/adi.pb", 0x201, 0o600); n != 3 { // O_WRONLY|O_CREAT
		t.Fatalf("creating a file under the mount: %d", n)
	}
	if _, err := os.Stat(filepath.Join(host, "adi", "adi.pb")); err != nil {
		t.Errorf("the file did not reach the host: %v", err)
	}
	if above, ok := p.resolve("/var/db"); !ok || above.kind != dirFD || above.root != nil {
		t.Errorf("the directory above the mount resolved to %+v, %v", above, ok)
	}
	for _, bad := range [][]Mount{{{Guest: "/", Host: host}}, {{Guest: "var/db", Host: host}}, {{Guest: GuestHome + "/", Host: host}}, {{Guest: "/var/db", Host: host}, {Guest: "/var/./db", Host: host}}} {
		if CheckMounts(bad, GuestHome) == nil {
			t.Errorf("mounts %v were accepted", bad)
		}
	}
	if err := CheckMounts([]Mount{{Guest: "/Users", Host: host}, {Guest: "/var/db", Host: host}}, GuestHome); err != nil {
		t.Errorf("a mount above the home, and another: %v", err)
	}
	for name, errno := range map[string]int64{
		"mkdir beside the mount": p.doMkdir("/var/db/other", 0o700),
		"open beside the mount":  p.doOpen("/var/db/fpsdx", 0x201, 0o600),
	} {
		if errno >= 0 {
			t.Errorf("%s: %d, want an errno", name, errno)
		}
	}
}

// Pre-existing symlinks inside a mount or home cannot escape outside the mount's os.Root.
func TestSymlinkContainment(t *testing.T) {
	parent := t.TempDir()
	home := filepath.Join(parent, "home")
	outside := filepath.Join(parent, "secret.txt")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "inside.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../secret.txt", filepath.Join(home, "rel-escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, "abs-escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("inside.txt", filepath.Join(home, "good-link")); err != nil {
		t.Fatal(err)
	}

	p := testMountsProcess(t, "", []Mount{{Guest: GuestHome, Host: home}})
	for _, bad := range []string{GuestHome + "/rel-escape", GuestHome + "/abs-escape"} {
		if n := p.doOpen(bad, 0, 0); n >= 0 {
			t.Errorf("open(%s) succeeded with fd %d, want error", bad, n)
		}
		if _, _, errno := p.describePath("stat", bad, true); errno == 0 {
			t.Errorf("stat(%s) succeeded, want error", bad)
		}
		if errno := p.doAccess(bad); errno == 0 {
			t.Errorf("access(%s) succeeded, want error", bad)
		}
	}
	// An internal relative symlink stays inside the mount and works.
	if n := p.doOpen(GuestHome+"/good-link", 0, 0); n < 0 {
		t.Errorf("open(good-link) failed: %d", n)
	} else {
		p.closeFD(uint64(n))
	}
	// Outside file must remain untouched.
	if data, err := os.ReadFile(outside); err != nil || string(data) != "top-secret" {
		t.Fatalf("outside file changed: %q (%v)", data, err)
	}
}

// A directory with a mount within it (the data volume's /Users, with the home in it) is the
// directory of the mount it is in, and lists what that has and the mount's name.
func TestMountWithinMountListing(t *testing.T) {
	users := t.TempDir()
	for _, name := range []string{"Shared", "demo"} {
		if err := os.Mkdir(filepath.Join(users, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A mount two levels within the home, where the home has no directory between them.
	home := t.TempDir()
	p := testMountsProcess(t, "", []Mount{{Guest: GuestHome, Host: home}, {Guest: GuestHome + "/work/proj", Host: t.TempDir()}, {Guest: "/Users", Host: users}})
	list := func(dir string, want ...string) {
		t.Helper()
		fdn := p.doOpen(dir, 0, 0)
		if fdn < 0 {
			t.Fatalf("open %s: %d", dir, fdn)
		}
		c, errno := p.list(p.fds[uint64(fdn)])
		if errno != 0 {
			t.Fatalf("list %s: %d", dir, errno)
		}
		if !slices.Equal(c.names, want) {
			t.Fatalf("listed %s as %v, want %v", dir, c.names, want)
		}
	}
	list("/Users", ".", "..", "Shared", "demo", "emu")
	list(GuestHome, ".", "..", "work")
	list(GuestHome+"/work", ".", "..", "proj")
	for _, path := range []string{GuestHome + "/work", GuestHome + "/work/proj"} {
		if _, errno := p.statOf(path, true); errno != 0 {
			t.Errorf("stat %s: %d", path, errno)
		}
	}
	// The directory between them is the home's, which what is made in it is made in.
	if info, err := os.Stat(filepath.Join(home, "work")); err != nil || !info.IsDir() {
		t.Errorf("the home has no directory work: %v", err)
	}
	if errno := p.doMkdir(GuestHome+"/work", 0o755); errno != -eEXIST {
		t.Errorf("mkdir %s/work: %d, want EEXIST", GuestHome, errno)
	}
	if errno := p.doMkdir(GuestHome+"/work/sub", 0o755); errno != 0 {
		t.Errorf("mkdir %s/work/sub: %d", GuestHome, errno)
	}
	if fdn := p.doOpen(GuestHome+"/work/file", 0x201, 0o644); fdn < 0 { // O_WRONLY|O_CREAT
		t.Errorf("create %s/work/file: %d", GuestHome, fdn)
	}
	list(GuestHome+"/work", ".", "..", "file", "proj", "sub")
	// What a mount is within is not empty: not removed by rmdir, nor by a rename over it.
	for _, name := range []string{"sub", "file"} {
		p.doUnlink(GuestHome+"/work/"+name, name == "sub")
	}
	if errno := p.doMkdir(GuestHome+"/other", 0o755); errno != 0 {
		t.Fatalf("mkdir other: %d", errno)
	}
	for what, c := range map[string]struct{ got, want int64 }{
		"rmdir work":           {p.doUnlink(GuestHome+"/work", true), -66},
		"rename other to work": {p.doRename(GuestHome+"/other", GuestHome+"/work"), -66},
	} {
		if c.got != c.want {
			t.Errorf("%s: %d, want %d", what, c.got, c.want)
		}
	}
	list(GuestHome+"/work", ".", "..", "proj")

	// A mount within Preboot's Cryptexes, which the image and dyld cache supply.
	mt, err := prebootMount(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	_, q := newOverlayTestMachine(t, []Mount{mt, {Guest: preboot + "/Cryptexes/App/foo", Host: t.TempDir()}})
	onMain(func() {
		for _, path := range []string{preboot + "/Cryptexes", preboot + "/Cryptexes/App", preboot + "/Cryptexes/App/foo"} {
			if _, errno := q.statOf(path, true); errno != 0 {
				t.Errorf("stat %s: %d", path, errno)
			}
		}
	})
}

// Allowed system directories list their entries instead of appearing empty.
func TestSystemDirListing(t *testing.T) {
	p := testMountsProcess(t, "", []Mount{{Guest: GuestHome, Host: t.TempDir()}})
	p.system = func(path string) (SystemFile, error) {
		switch path {
		case "/System/Library/FeatureFlags":
			return SystemFile{Dir: true, ReadDir: func() ([]string, error) { return []string{"Domain", "Global.plist"}, nil }}, nil
		case "/System/Library/FeatureFlags/Domain":
			return SystemFile{Dir: true, ReadDir: func() ([]string, error) { return []string{"CoreFoundation.plist"}, nil }}, nil
		case "/System/Library/FeatureFlags/Global.plist":
			return SystemFile{File: &fakeCacheFile{data: []byte("plist")}}, nil
		}
		return SystemFile{}, nil
	}
	fdn := p.doOpen("/System/Library/FeatureFlags", 0, 0)
	if fdn < 0 {
		t.Fatalf("open system dir: %d", fdn)
	}
	c, errno := p.list(p.fds[uint64(fdn)])
	if errno != 0 {
		t.Fatalf("list system dir: %d", errno)
	}
	want := []string{".", "..", "Domain", "Global.plist"}
	if !slices.Equal(c.names, want) {
		t.Fatalf("listed %v, want %v", c.names, want)
	}
	// ATTR_DIR_ENTRYCOUNT reflects the listed entries too.
	out, ok := packAttrs(&attrContext{fileInfo: fileInfo{mode: modeDir}, p: p, path: "/System/Library/FeatureFlags"}, [5]uint32{0, 0, 0x2, 0, 0}, 0)
	if !ok || le.Uint32(out[4:]) != 2 {
		t.Fatalf("ATTR_DIR_ENTRYCOUNT: ok=%v count=%d, want 2", ok, le.Uint32(out[4:]))
	}
}

func TestImageDirectoryCount(t *testing.T) {
	p := testMountsProcess(t, "", nil)
	reads := 0
	const dir = "/System/Library/FeatureFlags"
	p.system = func(path string) (SystemFile, error) {
		if path != dir {
			return SystemFile{}, nil
		}
		return SystemFile{Dir: true, Inode: &Inode{Mode: 0755}, ReadDir: func() ([]string, error) {
			reads++
			return []string{"Domain", "Global.plist"}, nil
		}}, nil
	}
	for range 2 {
		buf, errno := p.statOf(dir, true)
		if errno != 0 || le.Uint16(buf[6:]) != 4 || le.Uint64(buf[96:]) != 128 {
			t.Fatalf("image stat: %d, %x", errno, buf)
		}
		// The bulk path has only describePath's metadata before packing.
		_, info, errno := p.describePath("getattrlistbulk", dir, false)
		out, ok := packAttrs(&attrContext{fileInfo: info, p: p, path: dir}, [5]uint32{0, 0, 0x23}, 0)
		if errno != 0 || !ok || !bytes.Equal(out, append(le32(20, 1, 2), le64(128)...)) {
			t.Fatalf("image directory attributes: %d, %x", errno, out)
		}
	}
	if reads != 1 {
		t.Fatalf("listed the immutable directory %d times", reads)
	}
}

type fakeCacheFile struct{ data []byte }

func (f *fakeCacheFile) Size() int64 { return int64(len(f.data)) }
func (f *fakeCacheFile) Pread(off, n int64) ([]byte, error) {
	if off >= int64(len(f.data)) {
		return nil, nil
	}
	return f.data[off:min(off+n, int64(len(f.data)))], nil
}

// A symbolic link of the system volume to a directory on the way to the shared cache is a link
// to lstat and readlink, as dyld's realpath walks it, and the directory to everything else.
func TestSystemLinkToCacheDirectory(t *testing.T) {
	p := newProcess(t)
	const link, real, text = "/System/Library/Frameworks/CoreServices.framework/Frameworks",
		"/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks", "Versions/Current/Frameworks"
	p.system = func(path string) (SystemFile, error) {
		if path == link {
			return SystemFile{Dir: true, Real: real, Link: text}, nil
		}
		if path == real { // the directory itself is there: reading it as a link is EINVAL, not ENOENT
			return SystemFile{Dir: true}, nil
		}
		return SystemFile{}, nil
	}
	if _, info, errno := p.describePath("lstat", link, false); errno != 0 || info.mode != modeLink || info.size != int64(len(text)) {
		t.Fatalf("lstat: errno %d mode %#o size %d, want a link", errno, info.mode, info.size)
	}
	if target, info, errno := p.describePath("stat", link, true); errno != 0 || info.mode != modeDir || target.path != real {
		t.Fatalf("stat: errno %d mode %#o path %s, want the directory %s", errno, info.mode, target.path, real)
	}
	onMain(func() {
		buf := uint64(dataAddr)
		if n := p.doReadlink(link, buf, 64); n != int64(len(text)) || string(p.read(buf, uint64(n))) != text {
			t.Errorf("readlink: %d", n)
		}
		if n := p.doReadlink(real, buf, 64); n != -eINVAL {
			t.Errorf("readlink of the directory: %d, want EINVAL", n)
		}
	})
}

// A path of the data volume is read through to the release's template: a directory is given
// what the template has in it once, and what a guest then removes stays removed, for the next
// run too.
func TestDataVolume(t *testing.T) {
	template := map[string]TemplateEntry{
		".":                   {Dir: true, Names: []string{"Preferences", "zone"}},
		"Preferences":         {Dir: true, Names: []string{"Logging", "a.plist"}},
		"Preferences/Logging": {Dir: true},
		"Preferences/a.plist": {Size: 5, Inode: &Inode{Mode: 0o640}, Read: func() ([]byte, error) { return []byte("plist"), nil }},
		"zone":                {Link: "Preferences/Logging"},
	}
	asked := 0
	host, record := t.TempDir(), filepath.Join(t.TempDir(), "filled")
	mount := Mount{Guest: "/Library", Host: host, Record: record, Template: func(rel string) (TemplateEntry, error) {
		asked++
		return template[rel], nil
	}}
	p := testMountsProcess(t, "", []Mount{mount, {Guest: GuestHome, Host: t.TempDir()}})
	if _, err := os.Lstat(filepath.Join(host, "Preferences")); err == nil {
		t.Fatal("the template was copied before any path led into the volume")
	}
	p.resolve("/Library/Preferences/a.plist")
	if data, err := os.ReadFile(filepath.Join(host, "Preferences", "a.plist")); err != nil || string(data) != "plist" {
		t.Errorf("the template's file: %q, %v", data, err)
	}
	if st, err := os.Stat(filepath.Join(host, "Preferences", "a.plist")); err != nil || st.Mode().Perm() != 0o640 {
		t.Errorf("the template's file has mode %v (%v)", st.Mode(), err)
	}
	if link, err := os.Readlink(filepath.Join(host, "zone")); err != nil || link != "Preferences/Logging" {
		t.Errorf("the template's link: %q, %v", link, err)
	}
	if st, err := os.Stat(filepath.Join(host, "Preferences", "Logging")); err != nil || !st.IsDir() {
		t.Errorf("the template's directory: %v", err)
	}
	// Removed, a file of the template's does not come back, and nothing is asked twice.
	if errno := p.doUnlink("/Library/Preferences/a.plist", false); errno != 0 {
		t.Fatalf("unlink: %d", errno)
	}
	before := asked
	if n := p.doOpen("/Library/Preferences/a.plist", 0, 0); n != -eNOENT {
		t.Errorf("opening what was removed: %d", n)
	}
	if asked != before {
		t.Errorf("the template was asked %d more times about directories it had filled", asked-before)
	}
	// Nor in a run after this one, which reads what was filled.
	again := testMountsProcess(t, "", []Mount{mount, {Guest: GuestHome, Host: t.TempDir()}})
	before = asked
	if n := again.doOpen("/Library/Preferences/a.plist", 0, 0); n != -eNOENT || asked != before {
		t.Errorf("in the next run: open %d, the template asked %d times", n, asked-before)
	}
	// The root's links to /private are links, and lead there.
	if _, info, errno := p.describePath("lstat", "/var", false); errno != 0 || info.mode != modeLink {
		t.Errorf("lstat /var: mode %o errno %d", info.mode, errno)
	}
	if got := p.absolute("/var/db/x"); got != "/private/var/db/x" {
		t.Errorf("/var/db/x is %s", got)
	}
}

// Large template directories (>64 MB) are populated lazily: entering, listing, or statting them
// creates sparse placeholders with exact sizes and metadata without reading file bytes, and each
// file is materialized on demand (including through internal symlinks and across persisted runs).
func TestDataVolumeLazyLargeDir(t *testing.T) {
	const bigSize = 40 << 20 // two files = 80 MB > old 64 MB cap
	reads := map[string]int{}
	template := map[string]TemplateEntry{
		".":         {Dir: true, Names: []string{"Resources"}},
		"Resources": {Dir: true, Names: []string{"big1.icns", "big2.icns", "small.plist", "alias.plist"}},
		"Resources/big1.icns": {
			Size:  bigSize,
			Inode: &Inode{Mode: 0o644},
			Read:  func() ([]byte, error) { reads["big1.icns"]++; return []byte("big1"), nil },
		},
		"Resources/big2.icns": {
			Size:  bigSize,
			Inode: &Inode{Mode: 0o644},
			Read:  func() ([]byte, error) { reads["big2.icns"]++; return []byte("big2"), nil },
		},
		"Resources/small.plist": {
			Size:  5,
			Inode: &Inode{Mode: 0o644},
			Read:  func() ([]byte, error) { reads["small.plist"]++; return []byte("plist"), nil },
		},
		"Resources/alias.plist": {Link: "small.plist"},
	}
	host, record := t.TempDir(), filepath.Join(t.TempDir(), "filled")
	mount := Mount{Guest: "/Library", Host: host, Record: record, Template: func(rel string) (TemplateEntry, error) {
		return template[rel], nil
	}}
	p := newProcess(t)
	opened, err := openMounts([]Mount{mount, {Guest: GuestHome, Host: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeMounts(opened) })
	p.mounts = opened

	// Metadata queries (stat/lstat, getdirentries64, getattrlist with ATTR_CMN_FNDRINFO,
	// access, readlink, changeableMeta, statfs) on the directory and its large children must succeed with zero reads.
	if _, info, errno := p.describePath("stat", "/Library/Resources/big1.icns", true); errno != 0 || info.size != bigSize || info.mode&0o777 != 0o644 {
		t.Fatalf("stat big1.icns: errno=%d size=%d mode=%#o", errno, info.size, info.mode)
	}
	if _, info, errno := p.describePath("stat", "/Library/Resources/big2.icns", true); errno != 0 || info.size != bigSize {
		t.Fatalf("stat big2.icns: errno=%d size=%d", errno, info.size)
	}
	if errno := p.doAccess("/Library/Resources/big1.icns"); errno != 0 {
		t.Fatalf("access big1.icns: errno=%d", errno)
	}
	if _, _, errno := p.changeableMeta("/Library/Resources/big1.icns", true); errno != 0 {
		t.Fatalf("changeableMeta big1.icns: %d", errno)
	}
	if target, isLink := p.readLinkGuest("/Library/Resources/big1.icns"); isLink || target != "" {
		t.Fatalf("readLinkGuest big1.icns = (%q, %v), want (\"\", false)", target, isLink)
	}
	if resolved, errno := p.followGuestLink("/Library/Resources/alias.plist"); errno != 0 || resolved != "/Library/Resources/small.plist" {
		t.Fatalf("followGuestLink alias.plist = (%q, %d), want (/Library/Resources/small.plist, 0)", resolved, errno)
	}
	fc := &attrContext{fileInfo: fileInfo{mode: syscall.S_IFREG | 0o644}, p: p, path: "/Library/Resources/big1.icns"}
	if _, ok := packAttrs(fc, [5]uint32{attrReturned | attrCmnFndrInfo}, 0); !ok {
		t.Fatalf("packAttrs ATTR_CMN_FNDRINFO failed")
	}
	onMain(func() {
		buf := uint64(dataAddr)
		if n := p.doReadlink("/Library/Resources/alias.plist", buf, 64); n != int64(len("small.plist")) || string(p.read(buf, uint64(n))) != "small.plist" {
			t.Fatalf("readlink alias.plist: n=%d", n)
		}
		dirFD := p.doOpen("/Library/Resources", 0, 0)
		if dirFD < 0 {
			t.Fatalf("open /Library/Resources: %d", dirFD)
		}
		posAddr := buf + 4096
		p.write(posAddr, le64(0))
		if n := sysGetdirentries64(p, []uint64{uint64(dirFD), buf, 4096, posAddr}); n <= 0 {
			t.Fatalf("getdirentries64 /Library/Resources: %d", n)
		}
		pathAddr := buf + 4128
		p.write(pathAddr, append([]byte("/Library/Resources/big1.icns"), 0))
		if errno := sysStatfs64(p, []uint64{pathAddr, buf}); errno != 0 {
			t.Fatalf("statfs64 big1.icns: %d", errno)
		}
	})
	if len(reads) != 0 {
		t.Fatalf("template file bytes were read during metadata queries: %v", reads)
	}

	// Opening via internal symlink materializes only small.plist, not big1/big2.
	if fd := p.doOpen("/Library/Resources/alias.plist", 0, 0); fd < 0 {
		t.Fatalf("open alias.plist: %d", fd)
	}
	if data, err := os.ReadFile(filepath.Join(host, "Resources", "small.plist")); err != nil || string(data) != "plist" {
		t.Fatalf("small.plist content = %q, err=%v", data, err)
	}
	if reads["small.plist"] != 1 || reads["big1.icns"] != 0 || reads["big2.icns"] != 0 {
		t.Fatalf("unexpected reads after opening alias.plist: %v", reads)
	}

	// In a second run sharing the persisted data volume + record, big2.icns is still deferred:
	// statting it does not read, and opening it materializes it from the template.
	again := testMountsProcess(t, "", []Mount{mount, {Guest: GuestHome, Host: t.TempDir()}})
	if _, info, errno := again.describePath("stat", "/Library/Resources/big2.icns", true); errno != 0 || info.size != bigSize {
		t.Fatalf("second run stat big2.icns: errno=%d size=%d", errno, info.size)
	}
	if reads["big2.icns"] != 0 {
		t.Fatalf("second run read big2.icns on stat")
	}
	if fd := again.doOpen("/Library/Resources/big2.icns", 0, 0); fd < 0 {
		t.Fatalf("second run open big2.icns: %d", fd)
	}
	if data, err := os.ReadFile(filepath.Join(host, "Resources", "big2.icns")); err != nil || string(data) != "big2" {
		t.Fatalf("second run big2.icns content = %q, err=%v", data, err)
	}
	if reads["big2.icns"] != 1 || reads["big1.icns"] != 0 {
		t.Fatalf("unexpected reads after second run open: %v", reads)
	}

	// If a deferred file's template entry has no Read on reload, materialize must stop rather
	// than silently exposing the all-zero sparse placeholder.
	brokenMount := Mount{Guest: "/Library", Host: host, Record: record, Template: func(rel string) (TemplateEntry, error) {
		return TemplateEntry{}, nil
	}}
	broken := testMountsProcess(t, "", []Mount{brokenMount, {Guest: GuestHome, Host: t.TempDir()}})
	var caught any
	func() {
		defer func() { caught = recover() }()
		broken.doOpen("/Library/Resources/big1.icns", 0, 0)
	}()
	if _, ok := caught.(stop); !ok {
		t.Fatalf("expected stop when deferred template entry has nil Read, got %#v", caught)
	}
}

func TestPeerReadsGuestExecutable(t *testing.T) {
	peer := testMountsProcess(t, "", nil)
	peer.path = "/usr/libexec/helper"
	main := &Process{path: GuestExe, exe: []byte("loaded executable")}
	peer.m.procs = []*Process{main, peer}
	peer.m.hasMain = true
	n := peer.doOpen(GuestExe, 0, 0)
	if n < 0 {
		t.Fatalf("open executable: %d", n)
	}
	defer peer.closeFD(uint64(n))
	data, errno := peer.fds[uint64(n)].(*dataFile).pread(peer, 0, 64)
	if errno != 0 || !bytes.Equal(data, main.exe) {
		t.Fatalf("read executable: %q, errno %d", data, errno)
	}
	if n := peer.doOpen(GuestExe, 0x401, 0); n != -eACCES {
		t.Fatalf("truncate executable: %d", n)
	}
	main.path = "/bin/other"
	if _, ok := peer.lookup(GuestExe); ok {
		t.Fatal("exposed a system executable as the host guest")
	}
}

func TestStartupFileIDsBeforeStat(t *testing.T) {
	const cache = cryptex + "/System/Library/dyld/cache"
	p := testMountsProcess(t, "", nil)
	p.inodes = map[string]uint64{p.path: exeInode, guestDyld: dyldInode, cache: cacheInode}
	// A daemon resolved its own executable before this process ran.
	p.m.saw(fileID{deviceID, exeInode}, "/usr/libexec/helper")
	for _, tc := range []struct {
		volume uint32
		id     uint64
		want   string
	}{
		{deviceID, exeInode, GuestExe},
		{systemFSID, dyldInode, guestDyld},
		{deviceID, dyldInode, guestDyld},
		{volumeOf(cache).dev, cacheInode, cache},
		{deviceID, cacheInode, ""},
		{volumeOf(cache).dev, dyldInode, ""},
		{volumeOf(cache).dev, exeInode, ""},
		{deviceID, cacheInode + 1, ""},
	} {
		got, errno := p.objectByID(tc.volume, tc.id, true)
		if got != tc.want || tc.want == "" && errno != -eNOENT || tc.want != "" && errno != 0 {
			t.Errorf("volume %#x ID %#x: %q, errno %d, want %q", tc.volume, tc.id, got, errno, tc.want)
		}
	}
}

// getvolattrlist measured on macOS 27.2.1. Skipping invalid fields
// compacts the fixed values but leaves the strings at the same offset.
func TestPackVolumeCommonAttrs(t *testing.T) {
	p := testMountsProcess(t, "", []Mount{{Guest: "/private/tmp", Host: t.TempDir(), Data: true}})
	const objects = attrCmnName | attrCmnObjType | 0x10 | 0x20 | 0x40 | 0x80
	const mount = 0x1000
	for _, tc := range []struct {
		path, name, mount string
	}{
		{"/usr/lib/dyld", "dyld", "/"},
		{"/private/tmp/file", "Data", dataMount},
		{preboot + "/Cryptexes", "Preboot", preboot},
	} {
		c := &attrContext{fileInfo: fileInfo{mode: syscall.S_IFREG, ino: 77}, p: p, path: tc.path}
		for _, q := range []struct {
			mask            uint32
			opt             uint64
			start, tag, ref int
		}{
			{objects, 0, 4, 12, 40},
			{objects | attrReturned, 0, 24, 8, 12},
			{objects | attrReturned, optPackInvalid, 24, 12, 40},
		} {
			out, ok := packAttrs(c, [5]uint32{q.mask, attrVolInfo | mount}, q.opt)
			if !ok || len(out) < q.start+48 {
				t.Fatalf("%s mask %#x options %#x: %x", tc.path, q.mask, q.opt, out)
			}
			if q.start == 24 && !bytes.Equal(out[4:24], le32(attrReturned|0x11, mount, 0, 0, 0)) {
				t.Errorf("returned %x", out[4:24])
			}
			if n := reference(t, out, q.start); string(n) != tc.name+"\x00" || le.Uint32(out[q.start:]) != 48 {
				t.Errorf("%s name %q at %d", tc.path, n, le.Uint32(out[q.start:]))
			}
			if m := reference(t, out, q.start+q.ref); string(m) != tc.mount+"\x00" {
				t.Errorf("%s mount %q", tc.path, m)
			}
			fixed := out[q.start : q.start+48]
			if le.Uint32(fixed[q.tag:]) != 25 {
				t.Errorf("%s tag %d", tc.path, le.Uint32(fixed[q.tag:]))
			}
			for _, gap := range [][]byte{fixed[8:q.tag], fixed[q.tag+4 : q.ref], fixed[q.ref+8:]} {
				if !bytes.Equal(gap, make([]byte, len(gap))) {
					t.Errorf("%s nonzero object or padding: %x", tc.path, fixed)
				}
			}
		}
	}
}

func TestPackVolumeCommonInvalid(t *testing.T) {
	c := testFile(syscall.S_IFREG)
	for _, bit := range []uint32{attrCmnSecurity, 0x800000, 0x1000000, attrCmnFileID, 0x4000000} {
		if _, ok := packAttrs(c, [5]uint32{bit, attrVolInfo}, 0); ok {
			t.Errorf("accepted %#x without returned set", bit)
		}
	}
	if _, ok := packAttrs(c, [5]uint32{attrCmnObjType, attrVolInfo}, optPackInvalid); ok {
		t.Error("packed invalid fields without a returned set")
	}
	for _, bit := range []uint32{0x80000, 0x100000, 0x8000000, 0x10000000, 0x40000000} {
		if _, ok := packAttrs(c, [5]uint32{attrReturned | bit, attrVolInfo}, 0); ok {
			t.Errorf("accepted unsupported volume field %#x", bit)
		}
	}
	for _, opt := range []uint64{0, optPackInvalid} {
		out, ok := packAttrs(c, [5]uint32{attrReturned | volumeInvalid | 0x20000000 | 0x100, attrVolInfo}, opt)
		want := append(le32(88, attrReturned|0x20000100, 0, 0, 0, 0, 0, 0x7e), make([]byte, 56)...)
		if opt == optPackInvalid {
			le.PutUint32(want[32:], 56)
		}
		if !ok || !bytes.Equal(out, want) {
			t.Errorf("options %#x got %x, want %x", opt, out, want)
		}
	}
}

func TestPackUserAccess(t *testing.T) {
	p := testMountsProcess(t, "", []Mount{{Guest: "/private/tmp", Host: t.TempDir(), Data: true}})
	p.uid, p.gid = 501, 20
	for _, tc := range []struct {
		path string
		mode uint16
		want uint32
	}{
		{"/usr/lib/dyld", syscall.S_IFREG | 0755, 5},
		{"/private/tmp", syscall.S_IFDIR | 01777, 7},
		{"/private/tmp/private", syscall.S_IFREG | 0600, 0},
		{preboot + "/Cryptexes", syscall.S_IFDIR | 0777, 5},
	} {
		c := &attrContext{fileInfo: fileInfo{mode: tc.mode, owner: &Owner{}}, p: p, path: tc.path}
		for _, vol := range []uint32{0, attrVolInfo} {
			if out, ok := packAttrs(c, [5]uint32{0x200000, vol}, 0); !ok || !bytes.Equal(out, le32(8, tc.want)) {
				t.Errorf("%s volume %#x user access %x, want %d", tc.path, vol, out, tc.want)
			}
		}
	}
}

// hostInode is the number a guest is given of a host file.
func hostInode(t *testing.T, path string) uint64 {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Ino & 0xffffffff
}

// Asked for the real device, a file of a home that is mounted with no data volume around it has
// its folder as its parent, and a folder a firmlink leads to the one it is in on the data volume.
func TestRealParents(t *testing.T) {
	home, local := t.TempDir(), t.TempDir()
	for _, dir := range []string{home, local} {
		if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p := testMountsProcess(t, "", []Mount{
		{Guest: "/Users/guest", Host: home, Data: true},
		{Guest: "/usr/local", Host: local, Data: true, TemplateAt: dataTemplate + "/usr/local"},
	})
	parent := func(path string, options uint64) uint64 {
		t.Helper()
		_, info, errno := p.describePath("getattrlist", path, true)
		if errno != 0 {
			t.Fatalf("%s: errno %d", path, errno)
		}
		return p.attrsOf(info, path, options).parent()
	}
	number := func(path string) uint64 {
		t.Helper()
		_, info, errno := p.describePath("getattrlist", path, true)
		if errno != 0 {
			t.Fatalf("%s: errno %d", path, errno)
		}
		return info.ino
	}
	for _, options := range []uint64{0, optRealDev} {
		if got, want := parent("/Users/guest/file", options), hostInode(t, home); got != want {
			t.Errorf("options %#x: the home's file's parent is %#x, want %#x", options, got, want)
		}
		if got, want := parent("/usr/local/file", options), hostInode(t, local); got != want {
			t.Errorf("options %#x: /usr/local/file's parent is %#x, want %#x", options, got, want)
		}
	}
	if got, want := parent("/usr/local", 0), number("/usr"); got != want {
		t.Errorf("/usr/local's parent is %#x, want %#x", got, want)
	}
	if got, want := parent("/usr/local", optRealDev), number(dataMount+"/usr"); got != want {
		t.Errorf("/usr/local's parent on its volume is %#x, want %#x", got, want)
	}
}
