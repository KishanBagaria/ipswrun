package emulator

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClone(t *testing.T) {
	// A clone is a file of its own with what the first held, its mode, its date and its
	// attributes, and the owner it was given (tests/kernel/files/clone.c prints the same natively).
	p := newProcess(t)
	onMain(func() {
		home := p.mounts[0].root.Name()
		first := filepath.Join(home, "first")
		if err := os.WriteFile(first, []byte("held"), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Chmod(first, 0o754)
		os.Chtimes(first, time.Time{}, time.Unix(2000, 0))
		_, id, errno := p.changeable(GuestHome+"/first", true)
		if errno != 0 {
			t.Fatalf("the first file: errno %d", -errno)
		}
		p.m.xattrs[id] = map[string][]byte{"note": []byte("kept")}
		p.m.own(id, Owner{0, 0})

		if r := p.clone(GuestHome+"/first", GuestHome+"/copy", 0, nil); r != 0 {
			t.Fatalf("clone: %d", r)
		}
		st, err := os.Stat(filepath.Join(home, "copy"))
		held, _ := os.ReadFile(filepath.Join(home, "copy"))
		if err != nil || string(held) != "held" || st.Mode().Perm() != 0o754 || st.ModTime().Unix() != 2000 {
			t.Fatalf("the copy: %q %v %v", held, st, err)
		}
		_, copied, _ := p.changeable(GuestHome+"/copy", true)
		if copied == id || string(p.m.xattrs[copied]["note"]) != "kept" || p.m.owned(copied) != (Owner{0, 0}) {
			t.Fatalf("the copy's attributes %v, owner %v", p.m.xattrs[copied], p.m.owned(copied))
		}
		p.m.xattrs[copied]["note"][0] = 'K'
		if string(p.m.xattrs[id]["note"]) != "kept" {
			t.Fatal("the copy's attribute is the first's")
		}
		for what, c := range map[string]struct {
			to    string
			flags uint64
			want  int64
		}{
			"over a file":          {"/copy", 0, -eEXIST},
			"a flag there is not":  {"/other", 0x8000, -eINVAL},
			"not the owner's copy": {"/mine", cloneNoOwnerCopy, 0},
		} {
			if got := p.clone(GuestHome+"/first", GuestHome+c.to, c.flags, nil); got != c.want {
				t.Errorf("%s: %d, want %d", what, got, c.want)
			}
		}
		if _, mine, _ := p.changeable(GuestHome+"/mine", true); p.m.owned(mine) != (Owner{p.m.user.uid, p.m.user.gid}) {
			t.Errorf("a copy made without its owner is %v's", p.m.owned(mine))
		}
	})
}

func TestCloneDirAndFlags(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		home := p.mounts[0].root.Name()
		srcDir := filepath.Join(home, "csrc")
		subDir := filepath.Join(srcDir, "sub")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Errorf("mkdir: %v", err)
			return
		}
		if err := os.Chmod(srcDir, 0o750); err != nil {
			t.Errorf("chmod: %v", err)
			return
		}
		if err := os.WriteFile(filepath.Join(subDir, "f.txt"), []byte("hello-dir"), 0o640); err != nil {
			t.Errorf("write: %v", err)
			return
		}
		if err := os.Symlink("sub/f.txt", filepath.Join(srcDir, "lnk")); err != nil {
			t.Errorf("symlink: %v", err)
			return
		}
		if err := os.Symlink("../outside", filepath.Join(srcDir, "esc")); err != nil {
			t.Errorf("symlink esc: %v", err)
			return
		}
		if err := os.Symlink("csrc", filepath.Join(home, "symdir")); err != nil {
			t.Errorf("symlink symdir: %v", err)
			return
		}
		if err := os.Symlink(GuestHome+"/csrc", filepath.Join(home, "abs_symdir")); err != nil {
			t.Errorf("symlink abs_symdir: %v", err)
			return
		}
		if err := os.Symlink(GuestHome+"/csrc/sub/f.txt", filepath.Join(home, "abs_symfile")); err != nil {
			t.Errorf("symlink abs_symfile: %v", err)
			return
		}

		// Clone directory recursively.
		if r := p.clone(GuestHome+"/csrc", GuestHome+"/cdst", 0, nil); r != 0 {
			t.Errorf("clone dir = %d, want 0", r)
			return
		}
		got, err := os.ReadFile(filepath.Join(home, "cdst", "sub", "f.txt"))
		if err != nil || string(got) != "hello-dir" {
			t.Errorf("cloned subdir file = %q, %v", got, err)
		}
		if target, err := os.Readlink(filepath.Join(home, "cdst", "lnk")); err != nil || target != "sub/f.txt" {
			t.Errorf("cloned symlink inside dir = %q, %v", target, err)
		}
		// Clone dir into itself -> EINVAL; into existing -> EEXIST.
		if r := p.clone(GuestHome+"/csrc", GuestHome+"/csrc/inside", 0, nil); r != -eINVAL {
			t.Errorf("clone dir into self = %d, want -EINVAL (%d)", r, -eINVAL)
		}
		if r := p.clone(GuestHome+"/csrc", GuestHome+"/cdst", 0, nil); r != -eEXIST {
			t.Errorf("clone dir to existing = %d, want -EEXIST (%d)", r, -eEXIST)
		}
		// Symlink to dir: without NOFOLLOW clones dir; with NOFOLLOW clones symlink.
		if r := p.clone(GuestHome+"/symdir", GuestHome+"/symdir_follow", 0, nil); r != 0 {
			t.Errorf("clone sym-to-dir(0) = %d, want 0", r)
		} else if info, err := os.Lstat(filepath.Join(home, "symdir_follow")); err != nil || !info.IsDir() {
			t.Errorf("symdir_follow lstat = %v, %v, want dir", info, err)
		}
		if r := p.clone(GuestHome+"/symdir", GuestHome+"/symdir_nf", cloneNoFollow, nil); r != 0 {
			t.Errorf("clone sym-to-dir(NOFOLLOW) = %d, want 0", r)
		} else if info, err := os.Lstat(filepath.Join(home, "symdir_nf")); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("symdir_nf lstat = %v, %v, want symlink", info, err)
		}
		// Absolute guest symlinks to a directory and to a file follow the guest target when flags == 0.
		if r := p.clone(GuestHome+"/abs_symdir", GuestHome+"/abs_symdir_follow", 0, nil); r != 0 {
			t.Errorf("clone abs-sym-to-dir(0) = %d, want 0", r)
		} else if got, err := os.ReadFile(filepath.Join(home, "abs_symdir_follow", "sub", "f.txt")); err != nil || string(got) != "hello-dir" {
			t.Errorf("abs_symdir_follow/sub/f.txt = %q, %v", got, err)
		}
		if r := p.clone(GuestHome+"/abs_symfile", GuestHome+"/abs_symfile_follow", 0, nil); r != 0 {
			t.Errorf("clone abs-sym-to-file(0) = %d, want 0", r)
		} else if got, err := os.ReadFile(filepath.Join(home, "abs_symfile_follow")); err != nil || string(got) != "hello-dir" {
			t.Errorf("abs_symfile_follow = %q, %v", got, err)
		}

		// CLONE_NOFOLLOW_ANY and CLONE_RESOLVE_BENEATH via sysClonefileat.
		homeFD := p.doOpen(GuestHome, 0, 0)
		subFD := p.doOpen(GuestHome+"/csrc", 0, 0)
		defer p.closeFD(uint64(homeFD))
		defer p.closeFD(uint64(subFD))
		const p1, p2 uint64 = dataAddr, dataAddr + 0x80

		p.write(p1, str("symdir/sub/f.txt"))
		p.write(p2, str("nfa_out"))
		if r := sysClonefileat(p, []uint64{uint64(homeFD), p1, uint64(homeFD), p2, cloneNoFollowAny}); r != -eLOOP {
			t.Errorf("clonefileat(NOFOLLOW_ANY through sym) = %d, want -ELOOP (%d)", r, -eLOOP)
		}

		p.write(p1, str("../csrc/sub/f.txt"))
		p.write(p2, str("rb1"))
		if r := sysClonefileat(p, []uint64{uint64(subFD), p1, uint64(subFD), p2, cloneBeneath}); r != -eNOTCAPABLE {
			t.Errorf("clonefileat(RESOLVE_BENEATH ..) = %d, want -ENOTCAPABLE (%d)", r, -eNOTCAPABLE)
		}
		p.write(p1, str(GuestHome+"/csrc/sub/f.txt"))
		if r := sysClonefileat(p, []uint64{uint64(subFD), p1, uint64(subFD), p2, cloneBeneath}); r != -eNOTCAPABLE {
			t.Errorf("clonefileat(RESOLVE_BENEATH abs) = %d, want -ENOTCAPABLE (%d)", r, -eNOTCAPABLE)
		}
		p.write(p1, str("esc"))
		if r := sysClonefileat(p, []uint64{uint64(subFD), p1, uint64(subFD), p2, cloneBeneath}); r != -eNOTCAPABLE {
			t.Errorf("clonefileat(RESOLVE_BENEATH escaping sym) = %d, want -ENOTCAPABLE (%d)", r, -eNOTCAPABLE)
		}
		if r := sysClonefileat(p, []uint64{uint64(subFD), p1, uint64(subFD), p2, cloneBeneath | cloneNoFollow}); r != 0 {
			t.Errorf("clonefileat(RESOLVE_BENEATH|NOFOLLOW escaping sym) = %d, want 0", r)
		}
		p.write(p1, str("sub/f.txt"))
		p.write(p2, str("rb_ok"))
		if r := sysClonefileat(p, []uint64{uint64(subFD), p1, uint64(subFD), p2, cloneBeneath}); r != 0 {
			t.Errorf("clonefileat(RESOLVE_BENEATH ok) = %d, want 0", r)
		}

		// Cloning a directory containing a Unix domain socket stops via unimplemented and rolls back cleanly.
		sockPath := filepath.Join(srcDir, "sock")
		if err := os.WriteFile(sockPath, nil, 0o600); err != nil {
			t.Errorf("write sock placeholder: %v", err)
			return
		}
		_, sockID, _ := p.changeable(GuestHome+"/csrc/sock", false)
		p.m.sockets[sockID] = &socket{}
		p.survey = true
		before := len(p.missing)
		if r := p.clone(GuestHome+"/csrc", GuestHome+"/cdst_sock", 0, nil); r != -eNOSYS || len(p.missing) == before {
			t.Errorf("clone dir with socket = %d missing delta %d, want -ENOSYS + unimplemented", r, len(p.missing)-before)
		}
		p.survey = false
		delete(p.m.sockets, sockID)
		if _, err := os.Lstat(filepath.Join(home, "cdst_sock")); !os.IsNotExist(err) {
			t.Errorf("failed clone dir was not rolled back: %v", err)
		}
	})
}

func TestCloneTemplateDir(t *testing.T) {
	// Cloning a template-backed data-volume directory populates nested template subdirectories
	// and materializes deferred regular files before copying them, without materializing targets
	// of symlinks inside the cloned tree.
	reads := map[string]int{}
	template := map[string]TemplateEntry{
		".": {Dir: true, Names: []string{"Src", "outside.bin"}},
		"outside.bin": {
			Size:  16,
			Inode: &Inode{Mode: 0o644},
			Read:  func() ([]byte, error) { reads["outside.bin"]++; return []byte("outside-contents"), nil },
		},
		"Src": {Dir: true, Names: []string{"deferred.txt", "nested", "lnk"}},
		"Src/deferred.txt": {
			Size:  13,
			Inode: &Inode{Mode: 0o640},
			Read:  func() ([]byte, error) { reads["Src/deferred.txt"]++; return []byte("deferred-body"), nil },
		},
		"Src/nested": {Dir: true, Names: []string{"deep.txt", "sub"}},
		"Src/nested/deep.txt": {
			Size:  9,
			Inode: &Inode{Mode: 0o600},
			Read:  func() ([]byte, error) { reads["Src/nested/deep.txt"]++; return []byte("deep-body"), nil },
		},
		"Src/nested/sub": {Dir: true, Names: []string{"leaf.txt"}},
		"Src/nested/sub/leaf.txt": {
			Size:  9,
			Inode: &Inode{Mode: 0o644},
			Read:  func() ([]byte, error) { reads["Src/nested/sub/leaf.txt"]++; return []byte("leaf-body"), nil },
		},
		"Src/lnk": {Link: "../outside.bin"},
	}
	host, record := t.TempDir(), filepath.Join(t.TempDir(), "filled")
	mount := Mount{Guest: "/Library", Host: host, Data: true, Record: record, Template: func(rel string) (TemplateEntry, error) {
		return template[rel], nil
	}}
	p := newProcess(t)
	opened, err := openMounts([]Mount{mount, {Guest: GuestHome, Host: t.TempDir(), Data: true}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeMounts(opened) })
	p.mounts = opened

	var r int64
	onMain(func() {
		r = p.clone("/Library/Src", "/Library/Dst", 0, nil)
	})
	if r != 0 {
		t.Fatalf("clone template dir = %d, want 0", r)
	}
	for rel, want := range map[string]string{
		"Dst/deferred.txt":        "deferred-body",
		"Dst/nested/deep.txt":     "deep-body",
		"Dst/nested/sub/leaf.txt": "leaf-body",
	} {
		got, err := os.ReadFile(filepath.Join(host, rel))
		if err != nil || string(got) != want {
			t.Errorf("%s = %q (%v), want %q", rel, got, err, want)
		}
	}
	if target, err := os.Readlink(filepath.Join(host, "Dst", "lnk")); err != nil || target != "../outside.bin" {
		t.Errorf("Dst/lnk = %q (%v), want ../outside.bin", target, err)
	}
	if reads["outside.bin"] != 0 {
		t.Errorf("symlink target outside.bin was eagerly materialized (%d reads)", reads["outside.bin"])
	}
	for _, key := range []string{"Src/deferred.txt", "Src/nested/deep.txt", "Src/nested/sub/leaf.txt"} {
		if reads[key] != 1 {
			t.Errorf("reads[%q] = %d, want 1", key, reads[key])
		}
	}
}
