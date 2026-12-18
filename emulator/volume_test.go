package emulator

import (
	"bytes"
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

// TestRestoreAddedVolumes checks that the Preboot and Data volumes added to the restore disk
// name their own devices and UUIDs to statfs and the volume's attributes, as the root does.
func TestRestoreAddedVolumes(t *testing.T) {
	p := testMountsProcess(t, "", nil)
	root, pv, dv := volumeOf("/"), volumeOf(preboot), dataFiles
	root.uuid, root.device = "0123456789abcdef", "/dev/disk1s1"
	pv.uuid, pv.device = "preboot uuid    ", "/dev/disk1s2"
	dv.uuid, dv.device = "data volume uuid", "/dev/disk1s3"
	p.m.restoreRoot, p.m.restorePreboot, p.m.restoreData = &root, &pv, &dv
	for path, want := range map[string]volume{"/": root, preboot: pv, dataMount: dv, dataMount + "/Users": dv} {
		got := p.volumeAt(path)
		if got.device != want.device || got.uuid != want.uuid {
			t.Errorf("%s: device %q uuid %q, want %q %q", path, got.device, got.uuid, want.device, want.uuid)
		}
		b := p.statfsAt(path)
		if string(b[1112:1112+len(want.device)+1]) != want.device+"\x00" {
			t.Errorf("%s: statfs mount source is not %s", path, want.device)
		}
	}
	for _, v := range p.mounted() {
		if v.mount != "/dev" && v.device == "" {
			t.Errorf("getfsstat lists %s with no device", v.mount)
		}
	}
}

func TestSourceVersion(t *testing.T) {
	// apfs.fs's version.plist of macOS 27.3, whose newfs_apfs says it is 3288.60.11.0.1.
	if v, ok := sourceVersion("3288060011000001"); !ok || v != "3288.60.11.0.1" {
		t.Fatalf("%q, %v", v, ok)
	}
	for _, bad := range []string{"", "12", "x288060011000001"} {
		if _, ok := sourceVersion(bad); ok {
			t.Errorf("%q taken for a version", bad)
		}
	}
}

// TestIdentityVolumes checks that an identity is given a Preboot volume's UUID, the time its
// volumes were made and the hash of its boot manifest once, and keeps them.
func TestIdentityVolumes(t *testing.T) {
	dir := t.TempDir()
	first, err := DataIdentity(dir, "VirtualMac2,1")
	if err != nil {
		t.Fatal(err)
	}
	if parseUUID(first.PrebootUUID) == nil || first.PrebootUUID == first.BootUUID || first.Formatted == 0 || len(first.BootManifest) != 48 {
		t.Fatalf("identity %+v", first)
	}
	again, err := DataIdentity(dir, "VirtualMac2,1")
	if err != nil || again.PrebootUUID != first.PrebootUUID || again.Formatted != first.Formatted || !bytes.Equal(again.BootManifest, first.BootManifest) {
		t.Fatalf("kept %+v, %v; made %+v", again, err, first)
	}
}

// TestBaseIdentityUnchanged checks that an identity kept in a copy-on-write base before it
// had volumes is copied up and given them there, and the base is left as it is.
func TestBaseIdentityUnchanged(t *testing.T) {
	base, upper := t.TempDir(), t.TempDir()
	const kept = "serial-number C02XL0SPJGH5\nmlb-serial-number C02912300GU0000AD\nunique-chip-id 0x1234\nboot-uuid 3C8B6E5A-4A7D-4D63-9E43-0B4D3A1A9F21\nmac-address-ethernet0 36:aa:bb:cc:dd:01\n"
	if err := os.WriteFile(filepath.Join(base, identityFile), []byte(kept), 0o444); err != nil {
		t.Fatal(err)
	}
	id, err := resolveRunIdentity(Run{Identity: true, Data: upper, DataBase: base}, "VirtualMac2,1", "")
	if err != nil {
		t.Fatal(err)
	}
	if id.Serial != "C02XL0SPJGH5" || parseUUID(id.PrebootUUID) == nil {
		t.Fatalf("identity %+v", id)
	}
	if text, err := os.ReadFile(filepath.Join(base, identityFile)); err != nil || string(text) != kept {
		t.Fatalf("the base's identity is now %q, %v", text, err)
	}
	again, err := DataIdentity(upper, "VirtualMac2,1")
	if err != nil || again.PrebootUUID != id.PrebootUUID {
		t.Fatalf("the upper keeps %+v, %v; made %+v", again, err, id)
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

// A virtual Mac's network card's address is made up once, locally administered and of one
// device, and kept with the identity.
func TestIdentityCardMAC(t *testing.T) {
	dir := t.TempDir()
	id, err := DataIdentity(dir, "VirtualMac2,1")
	if err != nil || id.CardMAC != nil {
		t.Fatalf("identity %+v, %v", id, err)
	}
	if err := keepCardMAC(dir, &id); err != nil || len(id.CardMAC) != 6 || id.CardMAC[0]&3 != 2 {
		t.Fatalf("card address %x, %v", id.CardMAC, err)
	}
	made := id.CardMAC
	again, err := DataIdentity(dir, "VirtualMac2,1")
	if err != nil || !bytes.Equal(again.CardMAC, made) {
		t.Fatalf("kept %x, %v; made %x", again.CardMAC, err, made)
	}
	if err := keepCardMAC(dir, &again); err != nil || !bytes.Equal(again.CardMAC, made) {
		t.Fatalf("kept again %x, %v", again.CardMAC, err)
	}
}
