package emulator

import (
	"os"
	pathpkg "path"
	"path/filepath"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// dataRootTemplate is a small data volume template: a firmlink at the top (/Users), one
// beneath two folders of the volume's own (/System/Library/AssetsV2), and a folder of the
// volume on no firmlink's way (Library).
var dataRootTemplate = map[string]TemplateEntry{
	".":                       {Dir: true, Names: []string{"Library", "System", "Users"}, Inode: &Inode{Mode: 0o755}},
	"Library":                 {Dir: true, Inode: &Inode{Mode: 0o755}},
	"System":                  {Dir: true, Names: []string{"Library"}, Inode: &Inode{Mode: 0o755, Flags: flagRestricted}},
	"System/Library":          {Dir: true, Names: []string{"AssetsV2"}, Inode: &Inode{Mode: 0o755, Flags: flagRestricted}},
	"System/Library/AssetsV2": {Dir: true, Inode: &Inode{Mode: 0o755, Flags: flagRestricted}},
	"Users":                   {Dir: true, Names: []string{"Shared"}, Inode: &Inode{Mode: 0o755}},
	"Users/Shared":            {Dir: true, Inode: &Inode{Mode: 0o1777}},
}

func dataRootTemplateAt(at string) func(string) (TemplateEntry, error) {
	return func(rel string) (TemplateEntry, error) {
		return dataRootTemplate[pathpkg.Join(at, rel)], nil
	}
}

// dataRootMounts are the mounts of a macOS data volume kept in host, as dataVolumeWithBase
// makes them, and their templates by guest path.
func dataRootMounts(t *testing.T, host, base string) ([]Mount, map[string]func(string) (TemplateEntry, error)) {
	t.Helper()
	templates := map[string]func(string) (TemplateEntry, error){}
	var mounts []Mount
	for guest, rel := range map[string]string{"/Users": "Users", "/System/Library/AssetsV2": "System/Library/AssetsV2", dataMount: ""} {
		at := dataTemplate
		if rel != "" {
			at += "/" + rel
		}
		mt := Mount{Guest: guest, Host: filepath.Join(host, "volume", filepath.FromSlash(rel)), Record: filepath.Join(host, "filled"), Data: true, Template: dataRootTemplateAt(rel), TemplateAt: at}
		if base != "" {
			mt.Base, mt.BaseRecord = filepath.Join(base, "volume", filepath.FromSlash(rel)), filepath.Join(base, "filled")
		}
		if err := os.MkdirAll(mt.Host, 0o777); err != nil {
			t.Fatal(err)
		}
		mounts = append(mounts, mt)
		templates[guest] = mt.Template
	}
	return mounts, templates
}

// listedInodes is what getdirentries64 lists in dir, by name.
func listedInodes(t *testing.T, p *Process, dir string) map[string]uint64 {
	t.Helper()
	out := map[string]uint64{}
	onMain(func() {
		n := p.doOpen(dir, 0, 0)
		if n < 0 {
			t.Errorf("open %s: %d", dir, n)
			return
		}
		defer p.closeFD(uint64(n))
		buf, pos := uint64(dataAddr), uint64(dataAddr)+8192
		for {
			p.write(pos, le64(0))
			got := sysGetdirentries64(p, []uint64{uint64(n), buf, 4096, pos})
			if got < 0 {
				t.Errorf("getdirentries64 %s: %d", dir, got)
				return
			}
			if got == 0 {
				return
			}
			b := p.read(buf, uint64(got))
			for off := 0; off+21 <= len(b); {
				reclen, namlen := int(le.Uint16(b[off+16:])), int(le.Uint16(b[off+18:]))
				if reclen == 0 {
					break
				}
				out[string(b[off+21:off+21+namlen])] = le.Uint64(b[off:])
				off += reclen
			}
		}
	})
	return out
}

// statOf is what stat says of path: its number, owner, mode and flags.
func statOf(t *testing.T, p *Process, path string) (ino uint64, uid, gid uint32, mode uint16, flags uint32, errno int64) {
	t.Helper()
	onMain(func() {
		buf := uint64(dataAddr)
		if errno = p.doStat(path, buf, true); errno != 0 {
			return
		}
		b := p.read(buf, 144)
		ino, uid, gid, mode, flags = le.Uint64(b[8:]), le.Uint32(b[16:]), le.Uint32(b[20:]), le.Uint16(b[4:]), le.Uint32(b[116:])
	})
	return
}

// checkDataRoot checks that what a listing of the data volume's root says of each firmlinked
// folder is what stat says of it there and at its firmlink, and that the folders above
// AssetsV2 are the template's and not to be written by a user.
func checkDataRoot(t *testing.T, when string, p *Process) {
	t.Helper()
	listed := listedInodes(t, p, dataMount)
	for _, name := range []string{"Users", "System", "Library"} {
		ino, _, _, _, _, errno := statOf(t, p, dataMount+"/"+name)
		if errno != 0 || listed[name] == 0 || listed[name] != ino {
			t.Errorf("%s: %s listed as %d, stat %d (errno %d)", when, name, listed[name], ino, errno)
		}
	}
	data, _, _, _, _, _ := statOf(t, p, dataMount+"/Users")
	merged, _, _, _, _, _ := statOf(t, p, "/Users")
	if data != merged {
		t.Errorf("%s: %s/Users is %d, /Users %d", when, dataMount, data, merged)
	}
	for _, dir := range []string{"System", "System/Library"} {
		_, uid, gid, mode, flags, errno := statOf(t, p, dataMount+"/"+dir)
		if errno != 0 || uid != 0 || gid != 0 || mode&0o7777 != 0o755 || flags != flagRestricted {
			t.Errorf("%s: %s/%s is %d:%d %o flags %#x (errno %d), want the template's", when, dataMount, dir, uid, gid, mode, flags, errno)
		}
		var r int64
		onMain(func() {
			uid, gid := p.uid, p.gid
			p.uid, p.gid = 501, 20
			r = p.doMkdir(dataMount+"/"+dir+"/made", 0o755)
			p.uid, p.gid = uid, gid
		})
		if r != -ePERM {
			t.Errorf("%s: a user's mkdir in %s/%s = %d, want EPERM", when, dataMount, dir, r)
		}
	}
}

// A machine with a data volume, snapshotted and instantiated, lists its data volume's root as
// stat says it, keeps the folders above a firmlink's the template's, and keeps a descriptor open
// on a file of a firmlink the same file as its path; the snapshot copies each file once.
func TestDataRootSnapshot(t *testing.T) {
	host := t.TempDir()
	mounts, templates := dataRootMounts(t, host, "")
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "", mounts...)
	checkDataRoot(t, "before", p)
	// And of another machine's run with this one's volume as its base (--data-base), whose
	// upper has its own folders made on the way to the firmlinks'.
	upper := t.TempDir()
	over, _ := dataRootMounts(t, upper, host)
	// The host's umask when the mount points were created need not
	// match the modes from the data template.
	for _, dir := range []string{"System", "System/Library"} {
		if err := os.Chmod(filepath.Join(upper, "volume", dir), 0775); err != nil {
			t.Fatal(err)
		}
	}
	_, o := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "", over...)
	checkDataRoot(t, "on a base", o)

	// A later chmod belongs to the upper, even when the requested
	// mode equals the one mkdir gave it before the first boot.
	const parent = dataMount + "/System"
	const child = parent + "/Library"
	onMain(func() {
		o.uid, o.gid = 0, 0
		o.write(dataAddr, []byte(child+"\x00"))
		if r := sysChmod(o, []uint64{dataAddr, 0700}); r != 0 {
			t.Errorf("chmod: %d", r)
		}
		fd := o.doOpen(parent, 0, 0)
		if fd < 0 {
			t.Errorf("open: %d", fd)
			return
		}
		defer o.closeFD(uint64(fd))
		if r := sysFchmod(o, []uint64{uint64(fd), 0775}); r != 0 {
			t.Errorf("fchmod: %d", r)
		}
	})
	checkModes := func(when string, q *Process) {
		t.Helper()
		for dir, want := range map[string]uint16{parent: 0775, child: 0700} {
			_, _, _, mode, _, errno := statOf(t, q, dir)
			if errno != 0 || mode&07777 != want {
				t.Errorf("%s: %s mode %o (errno %d), want %o", when, dir, mode, errno, want)
			}
		}
	}
	checkModes("after chmod", o)
	_, again := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "", over...)
	checkModes("on remount", again)

	// Kept open: a file of a firmlink copied before the data volume's root, and one after.
	files := []string{"/System/Library/AssetsV2/kept", "/Users/Shared/kept"}
	fds := make([]int64, len(files))
	onMain(func() {
		uid, gid := p.uid, p.gid
		p.uid, p.gid = 0, 0
		for i, file := range files {
			fds[i] = p.doOpen(file, oCreate|2, 0o644)
		}
		p.uid, p.gid = uid, gid
	})
	for i, fd := range fds {
		if fd < 0 {
			t.Fatalf("open %s: %d", files[i], fd)
		}
	}
	var snap *Snapshot
	var err error
	onMain(func() { snap, err = m.Snapshot() })
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()

	// Each file is copied once, where it is in the data volume's copy.
	var copies []string
	filepath.WalkDir(snap.mountsDir, func(path string, d os.DirEntry, err error) error {
		if err == nil && d.Name() == "kept" {
			copies = append(copies, path)
		}
		return nil
	})
	if len(copies) != len(files) {
		t.Errorf("the snapshot has %d copies of %v: %v", len(copies), files, copies)
	}

	// The same of it in memory, and saved to disk and read again.
	saved := filepath.Join(t.TempDir(), "saved")
	if err := snap.Save(saved); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadSnapshot(saved)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Close()
	for when, s := range map[string]*Snapshot{"restored": snap, "loaded": loaded} {
		checkRestoredDataRoot(t, when, s, templates, files, fds)
	}
}

func checkRestoredDataRoot(t *testing.T, when string, snap *Snapshot, templates map[string]func(string) (TemplateEntry, error), files []string, fds []int64) {
	t.Helper()
	cfg := SnapshotRunConfig{Backend: BackendUnicorn, Unicorn: testUnicornForBackend(t, BackendUnicorn), Cache: &dyldcache.Cache{}, Home: t.TempDir(), Data: t.TempDir(), Templates: templates}
	var restored *Machine
	var err error
	onMain(func() { restored, err = snap.Instantiate(cfg) })
	if err != nil {
		t.Fatal(err)
	}
	defer onMain(restored.Close)
	q := restored.Main()
	checkDataRoot(t, when, q)

	for i, file := range files {
		var opened []byte
		var errno int64
		onMain(func() { opened, errno = q.fstatOf(uint64(fds[i])) })
		if errno != 0 {
			t.Fatalf("fstat of the descriptor of %s: %d", file, errno)
		}
		want := le.Uint64(opened[8:])
		for _, path := range []string{file, dataMount + file} {
			ino, _, _, _, _, errno := statOf(t, q, path)
			if errno != 0 || ino != want {
				t.Errorf(when+": %s is %d (errno %d), the descriptor %d", path, ino, errno, want)
			}
		}
		if listed := listedInodes(t, q, dataMount+pathpkg.Dir(file)); listed["kept"] != want {
			t.Errorf(when+": %s lists kept as %d, the descriptor %d", dataMount+pathpkg.Dir(file), listed["kept"], want)
		}
		// What is written through it is what its path reads.
		var size int64
		onMain(func() {
			buf := uint64(dataAddr)
			q.write(buf, []byte("written"))
			if n := sysPwrite(q, []uint64{uint64(fds[i]), buf, 7, 0}); n != 7 {
				t.Errorf(when+": write to the descriptor of %s = %d", file, n)
			}
			if errno := q.doStat(dataMount+file, buf, true); errno == 0 {
				size = int64(le.Uint64(q.read(buf+96, 8)))
			}
		})
		if size != 7 {
			t.Errorf(when+": %s is %d bytes after 7 were written through its descriptor", dataMount+file, size)
		}
	}
}
