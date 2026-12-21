package emulator

import (
	"os"
	"path/filepath"
	"testing"
)

// TestFsctlX2Kinds holds fsctl 'X' 2 to what was measured: ENOTTY of a file of an APFS volume,
// and a stop of what is not of one (anything of /dev, a descriptor of no path).
func TestFsctlX2Kinds(t *testing.T) {
	p := newProcess(t)
	if p.cache == nil || p.cache.Platform.Embedded() {
		t.Skip("needs a Mac's cache")
	}
	onMain(func() {
		const req = dataAddr
		p.write(req, make([]byte, 48))
		for _, c := range []struct {
			kind ctlKind
			path string
			want int64
		}{
			{ctlSystem, "/", -eNOTTY},
			{ctlOwn, GuestHome, -eNOTTY},
			{ctlOther, "/private/var/db", -eNOTTY},
			{ctlOther, "/dev/stdin", -eNOSYS}, // a link of devfs's, by FSOPT_NOFOLLOW
			{ctlOther, "/dev/disk0", -eNOSYS}, // a block device
			{ctlOther, "", -eNOSYS},           // a descriptor of no path
			{ctlDevDir, "/dev", -eNOSYS},
		} {
			p.missing = nil
			if r := p.fsctlOf(c.kind, c.path, 0, true, nil, fsctlUnknownX2, req, 0, nil); r != c.want || (r == -eNOSYS) != (len(p.missing) != 0) {
				t.Errorf("'X' 2 of %q (kind %d): %d, stops %d, want %d", c.path, c.kind, r, len(p.missing), c.want)
			}
		}
	})
}

// TestBulkAccessByDescriptor holds APFS's 'J' 13 to what was measured (macOS 27.3) of an open
// file and of the numbers no file has: a user is refused a path it may not read, and not a
// descriptor of it, which is not looked at; the root (2) and number 3 are ENOENT.
func TestBulkAccessByDescriptor(t *testing.T) {
	p := newProcess(t)
	if p.cache == nil || p.cache.Platform.Embedded() {
		t.Skip("needs a Mac's cache")
	}
	onMain(func() {
		home := p.mounts[0].root.Name()
		if err := os.WriteFile(filepath.Join(home, "shut"), nil, 0); err != nil {
			t.Fatal(err)
		}
		const req, ids, out = dataAddr, dataAddr + 0x100, dataAddr + 0x200
		ask := func(byPath bool, numbers ...uint64) (int64, []byte) {
			p.write(ids, le64(numbers...))
			p.write(out, []byte{0xee, 0xee})
			b := make([]byte, 40)
			le.PutUint32(b, uint32(len(numbers)))
			le.PutUint64(b[8:], ids)
			le.PutUint64(b[16:], out)
			p.write(req, b)
			return p.apfsBulkAccess(ctlOwn, GuestHome+"/shut", byPath, req, 0, nil), p.read(out, 2)
		}
		p.uid = 501
		if r, _ := ask(true, 0); r != -eACCES {
			t.Errorf("by a path it may not read: %d", r)
		}
		if r, said := ask(false, 2, 3); r != 0 || said[0] != 2 || said[1] != 2 {
			t.Errorf("by a descriptor, the root and number 3: %d %v", r, said)
		}
	})
}

// TestPrevLinkOrder holds APFS's 'J' 10 to what was measured (macOS 27.3): no data is EFAULT
// before a directory of /dev is ENOTSUP, whatever the options, and number 3 is said of as the
// root is.
func TestPrevLinkOrder(t *testing.T) {
	p := newProcess(t)
	if p.cache == nil || p.cache.Platform.Embedded() {
		t.Skip("needs a Mac's cache")
	}
	onMain(func() {
		p.uid = 0
		if r := p.apfsPrevLink(ctlDevDir, "/dev", 0, 0, nil); r != -eFAULT {
			t.Errorf("/dev, no data: %d", r)
		}
		p.write(dataAddr, le64(2))
		if r := p.apfsPrevLink(ctlDevDir, "/dev", dataAddr, 1, nil); r != -eNOTSUP {
			t.Errorf("/dev, options 1: %d", r)
		}
		for _, v := range []string{"/", dataMount} {
			p.write(dataAddr, le64(3))
			if r := p.apfsPrevLink(ctlSystem, v, dataAddr, 0, nil); r != 0 || p.u64(dataAddr) != 0 {
				t.Errorf("number 3 of %s: %d, says %d", v, r, p.u64(dataAddr))
			}
		}
	})
}
