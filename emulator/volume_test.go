package emulator

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOneDataVolume(t *testing.T) {
	// The home and the paths of the data volume are one volume, as on a Mac: a file is moved
	// and linked between them (tests/kernel/files/datavolume.c). A mount that is neither is its own.
	home, tmp, other := t.TempDir(), t.TempDir(), t.TempDir()
	p := testMountsProcess(t, "", []Mount{
		{Guest: GuestHome, Host: home, Data: true},
		{Guest: "/private/tmp", Host: tmp, Data: true},
		{Guest: "/Volumes/other", Host: other},
	})
	if err := os.WriteFile(filepath.Join(tmp, "made"), []byte("held"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := p.doRename("/private/tmp/made", GuestHome+"/moved"); r != 0 {
		t.Fatalf("a move from /private/tmp to the home: %d", r)
	}
	if held, err := os.ReadFile(filepath.Join(home, "moved")); err != nil || string(held) != "held" {
		t.Fatalf("the moved file: %q, %v", held, err)
	}
	if _, err := os.Lstat(filepath.Join(tmp, "made")); err == nil {
		t.Error("the file is still where it was moved from")
	}
	if r := p.doLink(GuestHome+"/moved", "/private/tmp/linked", false); r != 0 {
		t.Fatalf("a second name in /private/tmp: %d", r)
	}
	a, _ := os.Stat(filepath.Join(home, "moved"))
	b, _ := os.Stat(filepath.Join(tmp, "linked"))
	if a == nil || b == nil || !os.SameFile(a, b) {
		t.Error("the second name is of another file")
	}
	for what, got := range map[string]int64{
		"a move to a mount that is its own volume": p.doRename(GuestHome+"/moved", "/Volumes/other/moved"),
		"a link to one":  p.doLink(GuestHome+"/moved", "/Volumes/other/linked", false),
		"a clone to one": p.clone(GuestHome+"/moved", "/Volumes/other/cloned", 0, nil),
	} {
		if got != -eXDEV {
			t.Errorf("%s: %d, want EXDEV", what, got)
		}
	}
}

func TestRestoreRootMounts(t *testing.T) {
	p := testMountsProcess(t, "", []Mount{{Guest: "/private/tmp", Host: t.TempDir(), Data: true}})
	other := testMountsProcess(t, "", nil)
	root := volumeOf("/")
	root.name, root.uuid, root.device = "Restore", "0123456789abcdef", "/dev/disk7s3"
	p.m.restoreRoot = &root
	for _, path := range []string{"/", "/System/Applications"} {
		if got := p.volumeAt(path); got != root {
			t.Errorf("%s volume = %+v, want %+v", path, got, root)
		}
	}
	for _, path := range []string{preboot, dataMount, "/private/tmp/file"} {
		if v := p.volumeAt(path); v.device != "" || v.uuid == root.uuid {
			t.Errorf("%s incorrectly associated with media: %+v", path, v)
		}
	}
	for _, v := range p.mounted() {
		if v.mount == "/dev" {
			continue
		}
		if got := p.volumeAt(v.mount); got != v {
			t.Errorf("listed %+v, path returned %+v", v, got)
		}
		want := ""
		if v.mount == "/" {
			want = root.device
		}
		b := p.statfsAt(v.mount)
		if string(b[1112:1112+len(want)+1]) != want+"\x00" || string(oldStatfs(b)[209:209+len(want)+1]) != want+"\x00" {
			t.Errorf("%s: statfs mount source differs from %q", v.mount, want)
		}
	}
	if other.volumeAt("/") != volumeOf("/") || other.volumeAt(dataMount) != dataFiles || other.volumeAt(preboot) != volumeOf(preboot) {
		t.Error("restore attachment leaked to another machine")
	}
}

func TestFirmlinkNames(t *testing.T) {
	host := t.TempDir()
	p := testMountsProcess(t, "", []Mount{
		{Guest: "/usr/local", Host: host, Data: true, TemplateAt: dataTemplate + "/other/local"},
		{Guest: "/private/var", Host: t.TempDir(), Data: true, TemplateAt: "/private/var"},
		{Guest: dataMount + "/other/local/override", Host: t.TempDir()},
	})
	const raw = dataMount + "/other/local"
	if err := os.WriteFile(filepath.Join(host, "file"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := p.unmergedPath("/usr/local/file"); got != raw+"/file" {
		t.Errorf("physical path %q", got)
	}
	for input, want := range map[string]string{
		raw + "/file":              "/usr/local/file",
		raw + "/..":                "/usr",
		raw + "/override/file":     raw + "/override/file",
		raw + "ity":                raw + "ity",
		dataMount + "/other":       dataMount + "/other",
		dataMount + "/private/var": dataMount + "/private/var",
	} {
		if got := p.absolute(input); got != want {
			t.Errorf("%s resolved to %s, want %s", input, got, want)
		}
	}
	if got := p.doRename(raw+"/file", "/usr/local/moved"); got != 0 {
		t.Fatalf("rename returned %d", got)
	}
	if contents, err := os.ReadFile(filepath.Join(host, "moved")); err != nil || string(contents) != "data" {
		t.Fatalf("moved file %q: %v", contents, err)
	}
}
