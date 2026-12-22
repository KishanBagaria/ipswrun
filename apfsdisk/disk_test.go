package apfsdisk

import (
	"bytes"
	"compress/gzip"
	"io"
	"maps"
	"os"
	"slices"
	"testing"
	"time"

	apfs "github.com/KishanBagaria/go-apfs"
	"github.com/KishanBagaria/go-apfs/types"
)

// blockImage is a disk of which only some blocks are not zero.
type blockImage struct {
	size   int64
	blocks map[uint64][]byte
}

func (m *blockImage) ReadAt(p []byte, off int64) (int, error) {
	if off >= m.size {
		return 0, io.EOF
	}
	clear(p)
	n := len(p)
	if int64(n) > m.size-off {
		n = int(m.size - off)
	}
	for b, data := range m.blocks {
		start := int64(b) * blockSize
		lo, hi := max(start, off), min(start+blockSize, off+int64(n))
		if lo < hi {
			copy(p[lo-off:hi-off], data[lo-start:hi-start])
		}
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// fixture is an APFS container of one volume, of the system role, made on macOS 27.3 with
// hdiutil create -size 1536m -fs APFS, diskutil apfs addVolume -role S and the first volume
// then deleted: the blocks of its partition that are not zero.
func fixture(t *testing.T) *blockImage {
	t.Helper()
	f, err := os.Open("testdata/system-container.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	m := &blockImage{size: int64(le.Uint64(raw)), blocks: map[uint64][]byte{}}
	for raw = raw[8:]; len(raw) >= 8+blockSize; raw = raw[8+blockSize:] {
		m.blocks[le.Uint64(raw)] = raw[8 : 8+blockSize]
	}
	return m
}

var (
	testGroup   = [16]byte{0xd9, 0x9c, 0xaf, 0x97, 0x38, 0x0f, 0x49, 0xd6, 0x8e, 0x64, 0x9e, 0x52, 0xa5, 0x00, 0x26, 0x81}
	testPreboot = [16]byte{0x97, 0x9a, 0x00, 0xc5, 0x0d, 0x0e, 0x4b, 0x6e, 0x85, 0x80, 0x84, 0xe9, 0xd5, 0xd5, 0x47, 0x0d}
)

func compose(t *testing.T, base *blockImage) (*Disk, []Added) {
	t.Helper()
	key, err := KeyOSVersion("26B131")
	if err != nil {
		t.Fatal(err)
	}
	f := Format{Group: testGroup, By: "newfs_apfs (3288.60.11.0.1)", KeyOSVersion: key, Time: time.Unix(1797452199, 145075839)}
	d, added, err := AddVolumes(base, base.size, f, []Volume{
		{Name: "Preboot", Role: RolePreboot, UUID: testPreboot},
		{Name: "Data", Role: RoleData, UUID: testGroup, InGroup: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	return d, added
}

func TestKeyOSVersion(t *testing.T) {
	// 26C62, as the volumes newfs_apfs made on macOS 27.3 (26C62) have it.
	if v, err := KeyOSVersion("26C62"); err != nil || v != 0x1a43003e {
		t.Fatalf("26C62: %#x, %v", v, err)
	}
	for _, bad := range []string{"", "26", "B131", "26B", "2600B1"} {
		if _, err := KeyOSVersion(bad); err == nil {
			t.Errorf("%q was taken for a build", bad)
		}
	}
}

func TestNameHash(t *testing.T) {
	// The keys of the root's parent's records in an empty volume newfs_apfs made.
	for name, want := range map[string]uint32{"root": 0xb671e405, "private-dir": 0xaca68c0c} {
		if got := nameHash(name) | uint32(len(name)+1); got != want {
			t.Errorf("%s: %#x, not %#x", name, got, want)
		}
	}
}

// TestAddVolumes checks the container with the volumes added: every object it changed or made
// is whole, its checkpoint has the volumes, its space manager counts the blocks they took
// and the original is untouched.
func TestAddVolumes(t *testing.T) {
	base := fixture(t)
	before := map[uint64][]byte{}
	for b, data := range base.blocks {
		before[b] = slices.Clone(data)
	}
	d, added := compose(t, base)
	if len(added) != 2 || added[0].Index != 0 || added[1].Index != 2 {
		t.Fatalf("added %+v: the volumes take the free indexes 0 and 2", added)
	}
	for b, data := range base.blocks {
		if !bytes.Equal(before[b], data) {
			t.Fatalf("block %d of the original changed", b)
		}
	}
	old, err := openContainer(&Disk{base: base, size: base.size, blocks: map[uint64][]byte{}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := openContainer(d)
	if err != nil {
		t.Fatal(err)
	}
	if c.xid != old.xid || c.sbAt != old.sbAt {
		t.Fatalf("checkpoint %d at %d, not %d at %d", c.xid, c.sbAt, old.xid, old.sbAt)
	}
	first, _ := d.block(0)
	if !bytes.Equal(first, c.sb) {
		t.Fatal("block 0 is not the checkpoint's superblock")
	}
	bitmaps := bitmapBlocks(t, c)
	for _, b := range slices.Sorted(maps.Keys(d.blocks)) {
		data, _ := d.block(b)
		_, _, typ, sub := object(data)
		if bitmaps[b] {
			continue // a space manager's bitmap, which has no header
		}
		if !types.VerifyChecksum(data) {
			t.Errorf("block %d: bad checksum", b)
		}
		if sub == typeExtentRef || sub == typeSnapMeta || typ&typeMask == typeSpaceman || typ&typeMask == typeCIB {
			continue // what go-apfs does not read: the trees are compared with newfs_apfs's in TestNewfsLayout
		}
		if _, err := types.ReadObj(d, b); err != nil {
			t.Errorf("block %d: %v", b, err)
		}
	}
	// The space manager counts the volumes' twelve blocks, each once.
	smOld, _, _ := old.ephemeralObject(le.Uint64(old.sb[nxSpaceman:]), typeSpaceman)
	smNew, _, _ := c.ephemeralObject(le.Uint64(c.sb[nxSpaceman:]), typeSpaceman)
	if got, want := le.Uint64(smNew[smFreeCount:]), le.Uint64(smOld[smFreeCount:])-2*volBlocks; got != want {
		t.Fatalf("free blocks %d, not %d", got, want)
	}
	// The volumes, as the object map has them.
	_, _, recs, err := c.omapLeaf()
	if err != nil {
		t.Fatal(err)
	}
	roles := map[uint16][]byte{}
	for i := range 3 {
		oid := le.Uint64(c.sb[nxFSOids+i*8:])
		at, ok := lookup(recs, oid, c.xid)
		if !ok {
			t.Fatalf("volume %d is not in the object map", i)
		}
		v, err := c.physicalVolume(at, oid)
		if err != nil {
			t.Fatal(err)
		}
		if le.Uint32(v[fsIndex:]) != uint32(i) {
			t.Errorf("volume %d says it is %d", i, le.Uint32(v[fsIndex:]))
		}
		roles[le.Uint16(v[fsRole:])] = v
	}
	for role, group := range map[uint16][16]byte{RoleSystem: testGroup, RoleData: testGroup, RolePreboot: {}} {
		v := roles[role]
		if v == nil || !bytes.Equal(v[fsGroup:fsGroup+16], group[:]) {
			t.Errorf("role %#x: no volume, or not of group %x", role, group)
		}
	}
	if !bytes.Equal(roles[RoleData][fsUUID:fsUUID+16], testGroup[:]) || string(roles[RolePreboot][fsName:fsName+8]) != "Preboot\x00" {
		t.Error("the volumes' names or identifiers are not those given")
	}
}

// bitmapBlocks is where the space manager's bitmaps are, for a container of one chunk-info block.
func bitmapBlocks(t *testing.T, c *container) map[uint64]bool {
	sm, _, err := c.ephemeralObject(le.Uint64(c.sb[nxSpaceman:]), typeSpaceman)
	if err != nil || le.Uint32(sm[smCABCount:]) != 0 {
		t.Fatalf("space manager: %v", err)
	}
	cib, err := c.physicalObject(le.Uint64(sm[le.Uint32(sm[smAddrOffset:]):]), typeCIB)
	if err != nil {
		t.Fatal(err)
	}
	m := map[uint64]bool{}
	for j := range le.Uint32(cib[36:]) {
		m[le.Uint64(cib[40+j*32+24:])] = true
	}
	return m
}

// TestNewfsLayout checks that an empty volume's trees are laid out as newfs_apfs lays out the
// fixture's, but for when each was made.
func TestNewfsLayout(t *testing.T) {
	base := fixture(t)
	orig, err := openContainer(&Disk{base: base, size: base.size, blocks: map[uint64][]byte{}})
	if err != nil {
		t.Fatal(err)
	}
	_, _, recs, _ := orig.omapLeaf()
	oid := le.Uint64(orig.sb[nxFSOids+8:])
	at, _ := lookup(recs, oid, orig.xid)
	sys, err := orig.physicalVolume(at, oid)
	if err != nil {
		t.Fatal(err)
	}
	f := Format{Time: time.Unix(0, int64(le.Uint64(sys[fsLastMod:])))}
	blocks := []uint64{1, 2, 3, 4, 5, 6}
	objs, err := emptyVolume(Volume{Name: "Macintosh HD", Role: RoleSystem}, f, le.Uint64(sys[16:]), 1, oid, blocks)
	if err != nil {
		t.Fatal(err)
	}
	theirs := map[int]uint64{volOmap: le.Uint64(sys[fsOmap:]), volExtentRef: le.Uint64(sys[fsExtentRef:]), volSnapMeta: le.Uint64(sys[fsSnapMeta:])}
	om, _ := orig.d.block(theirs[volOmap])
	theirs[volOmapTree] = le.Uint64(om[omapTree:])
	tree, _ := orig.d.block(theirs[volOmapTree])
	_, vrecs, _ := readNode(tree)
	theirs[volRoot] = le.Uint64(vrecs[0].val[8:])
	for slot, at := range theirs {
		want, _ := orig.d.block(at)
		got := slices.Clone(objs[slot])
		if slot == volRoot {
			clearTimes(want)
			clearTimes(got)
		}
		// The header, and the addresses within: where each object is.
		skip := map[int]bool{volOmap: true, volOmapTree: true}
		if skip[slot] {
			continue
		}
		if !bytes.Equal(got[32:], want[32:]) {
			t.Errorf("object %d differs from newfs_apfs's", slot)
		}
	}
	// The fields of the superblock past those go-apfs knows, for a volume of the system role.
	if !bytes.Equal(objs[volSuperblock][0x420:0x500], sys[0x420:0x500]) {
		t.Errorf("superblock tail %x, not %x", objs[volSuperblock][0x420:0x480], sys[0x420:0x480])
	}
}

// clearTimes zeroes the times in an empty volume's file-system tree, whose records are where
// newfs_apfs puts them.
func clearTimes(b []byte) {
	_, recs, _ := readNode(b)
	for _, r := range recs {
		switch le.Uint64(r.key) >> 60 {
		case recDirRec:
			clear(r.val[8:16])
		case recInode:
			clear(r.val[16:48])
		}
	}
	clear(b[:32])
}

// TestReadBack reads each volume added through go-apfs, which reads a container of one volume:
// the others are left out of a copy of the checkpoint's superblock, which has it first.
func TestReadBack(t *testing.T) {
	d, added := compose(t, fixture(t))
	c, err := openContainer(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range added {
		sb := slices.Clone(c.sb)
		clear(sb[nxFSOids : nxFSOids+nxMaxVolumes*8])
		le.PutUint64(sb[nxFSOids:], a.OID) // go-apfs reads the first
		seal(sb)
		one := &Disk{base: d, size: d.size, blocks: map[uint64][]byte{0: sb, c.sbAt: sb}}
		r, err := apfs.OpenReader(one, one.size)
		if err != nil {
			t.Fatalf("volume %d: %v", a.Index, err)
		}
		entries, err := r.ReadDirID(rootDir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("volume %d: root %v, %v", a.Index, entries, err)
		}
		info, err := r.Stat("/")
		if err != nil || info.RawMode != 0o040755 {
			t.Fatalf("volume %d: root %+v, %v", a.Index, info, err)
		}
	}
}

func TestDiskReadAt(t *testing.T) {
	base := &blockImage{size: 4 * blockSize, blocks: map[uint64][]byte{1: bytes.Repeat([]byte{1}, blockSize)}}
	d := &Disk{base: base, size: base.size, blocks: map[uint64][]byte{2: bytes.Repeat([]byte{2}, blockSize)}}
	p := make([]byte, 2*blockSize)
	if n, err := d.ReadAt(p, blockSize+blockSize/2); n != len(p) || err != nil {
		t.Fatalf("%d, %v", n, err)
	}
	if p[0] != 1 || p[blockSize/2-1] != 1 || p[blockSize/2] != 2 || p[3*blockSize/2-1] != 2 || p[3*blockSize/2] != 0 {
		t.Fatal("blocks not in their places")
	}
	if n, err := d.ReadAt(p, 3*blockSize); n != blockSize || err != io.EOF {
		t.Fatalf("past the end: %d, %v", n, err)
	}
}

// A container that is a partition of a disk is read through the whole disk with its blocks in
// their places, shifted by where the partition starts, and the rest of the disk as it is.
func TestDiskOn(t *testing.T) {
	const at = 5 * 512
	whole := &blockImage{size: 6 * blockSize, blocks: map[uint64][]byte{0: bytes.Repeat([]byte{9}, blockSize)}}
	d := &Disk{base: io.NewSectionReader(whole, at, 5*blockSize-at), size: 5*blockSize - at, blocks: map[uint64][]byte{1: bytes.Repeat([]byte{2}, blockSize)}}
	p := make([]byte, whole.size)
	if n, err := d.On(whole, at).ReadAt(p, 0); n != len(p) || err != nil {
		t.Fatalf("%d, %v", n, err)
	}
	if p[0] != 9 || p[blockSize-1] != 9 || p[at+blockSize-1] != 0 || p[at+blockSize] != 2 || p[at+2*blockSize-1] != 2 || p[at+2*blockSize] != 0 {
		t.Fatal("the container's blocks are not where its partition puts them")
	}
}

// An object's latest record by a transaction, a deletion, leaves it in no block.
func TestLookupDeleted(t *testing.T) {
	val := func(flags uint32, at uint64) []byte {
		v := make([]byte, 16)
		le.PutUint32(v, flags)
		le.PutUint64(v[8:], at)
		return v
	}
	recs := []record{{omapKey(5, 1), val(0, 100)}, {omapKey(5, 3), val(1, 0)}, {omapKey(5, 6), val(0, 200)}}
	for xid, want := range map[uint64]uint64{0: 0, 2: 100, 4: 0, 6: 200} {
		if at, found := lookup(recs, 5, xid); at != want || found != (want != 0) {
			t.Errorf("as of %d: %d %v, want %d", xid, at, found, want)
		}
	}
}

// A block number past the end, however large, is not read.
func TestDiskBlockPastTheEnd(t *testing.T) {
	d := &Disk{base: &blockImage{size: 4 * blockSize}, size: 4 * blockSize, blocks: map[uint64][]byte{}}
	for _, b := range []uint64{4, 1<<63 + 1} {
		if _, err := d.block(b); err == nil {
			t.Errorf("block %#x read", b)
		}
	}
}

// Volumes are added to a container whose object map's table of contents has no room left.
func TestAddVolumesFullTable(t *testing.T) {
	base := fixture(t)
	c, err := openContainer(&Disk{base: base, size: base.size, blocks: map[uint64][]byte{}})
	if err != nil {
		t.Fatal(err)
	}
	leaf, leafAt, recs, err := c.omapLeaf()
	if err != nil {
		t.Fatal(err)
	}
	full, err := leafNode(recs, true, len(recs)*4, nil, le.Uint32(leaf[blockSize-infoSize:]))
	if err != nil {
		t.Fatal(err)
	}
	copy(full[8:32], leaf[8:32])
	le.PutUint16(full[34:], le.Uint16(leaf[34:]))
	seal(full)
	base.blocks[leafAt] = full
	d, added := compose(t, base)
	c, err = openContainer(d)
	if err != nil {
		t.Fatal(err)
	}
	_, _, recs, err = c.omapLeaf()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range added {
		if _, found := lookup(recs, a.OID, c.xid); !found {
			t.Errorf("volume %#x is not in the object map", a.OID)
		}
	}
}
