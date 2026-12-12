package emulator

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// An ACL may allow an operation that owner mode alone would deny. Verify
// the host mode is restored after both success and host syscall failure.
func TestACLParentMode(t *testing.T) {
	base, upper := t.TempDir(), t.TempDir()
	dir := filepath.Join(base, "dir")
	if err := os.Mkdir(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	const mount = "/Library/ACLTest"
	m, p := newOverlayTestMachine(t, []Mount{{Guest: mount, Host: upper, Base: base, Data: true}})
	p.uid, p.gid = m.user.uid, m.user.gid
	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	m.setACL(hostFileOf(&st), &acl{entries: [][]byte{
		ace(groupPrefix, wellKnownEverybody, acePermit, rightAppendData),
	}})
	check := func() {
		t.Helper()
		for _, root := range []string{base, upper} {
			info, err := os.Stat(filepath.Join(root, "dir"))
			if err != nil || info.Mode().Perm() != 0o500 {
				t.Fatalf("mode after name change in %s: %v %v", root, info, err)
			}
		}
	}
	const name = mount + "/dir/new"
	if r := p.doMkdir(name, 0o700); r != 0 {
		t.Fatalf("ACL grant: mkdir = %d", r)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(upper, "dir"), 0o700) })
	check()
	if r := p.doMkdir(name, 0o700); r != -eEXIST {
		t.Fatalf("existing name: mkdir = %d", r)
	}
	check()
	if r := p.doUnlink(name, true); r != -eACCES {
		t.Fatalf("delete without grant = %d", r)
	}
	check()
	if _, err := os.Stat(filepath.Join(dir, "new")); !os.IsNotExist(err) {
		t.Fatalf("changed snapshot base: %v", err)
	}
}

func TestACLSearchOnlyAndMove(t *testing.T) {
	upper := t.TempDir()
	const mount = "/Library/ACLTest"
	m, p := newOverlayTestMachine(t, []Mount{{Guest: mount, Host: upper, Data: true}})
	p.uid, p.gid = m.user.uid, m.user.gid
	for _, tc := range []struct {
		name   string
		mode   os.FileMode
		rights uint32
	}{{"search", 0o100, rightWriteData | rightDeleteChild}, {"source", 0o500, rightAppendData}, {"dest", 0o700, 0}} {
		path := filepath.Join(upper, tc.name)
		if err := os.Mkdir(path, tc.mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(path, 0o700) })
		var st syscall.Stat_t
		if err := syscall.Stat(path, &st); err != nil {
			t.Fatal(err)
		}
		if tc.rights != 0 {
			m.setACL(hostFileOf(&st), &acl{entries: [][]byte{ace(groupPrefix, wellKnownEverybody, acePermit, tc.rights)}})
		}
	}
	const file = mount + "/search/new"
	if fd := p.doOpen(file, 0x200|1, 0o600); fd < 0 {
		t.Fatalf("create in search-only directory = %d", fd)
	} else {
		p.closeFD(uint64(fd))
	}
	if r := p.doOpen(file, 0x200|0x800|1, 0o600); r != -eEXIST {
		t.Fatalf("exclusive create in search-only directory = %d", r)
	}
	if r := p.doRename(file, file+"2"); r != 0 {
		t.Fatalf("rename in search-only directory = %d", r)
	}
	if r := p.doUnlink(file+"2", false); r != 0 {
		t.Fatalf("remove in search-only directory = %d", r)
	}
	if r := p.doRename(mount+"/source", mount+"/dest/moved"); r != 0 {
		t.Fatalf("move directory = %d", r)
	}
	for path, mode := range map[string]os.FileMode{"search": 0o100, "dest/moved": 0o500} {
		info, err := os.Stat(filepath.Join(upper, path))
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("mode after change on %s: %v %v", path, info, err)
		}
	}
}
