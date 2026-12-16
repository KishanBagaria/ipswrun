package apfsdisk

import (
	"bytes"
	"fmt"
	"hash/crc32"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/blacktop/go-apfs/types"
)

// Volume roles (apfs_role).
const (
	RoleSystem  = 0x0001
	RolePreboot = 0x0010
	RoleData    = 0x0040
)

// Volume is an empty volume to add.
type Volume struct {
	Name    string
	Role    uint16
	UUID    [16]byte
	InGroup bool // of the container's volume group (Format.Group)
}

// Format is what the volumes added have of the one who made them.
type Format struct {
	// Group is the volume group's identifier, which the container's system volume and the
	// volumes added that are of it are given; zero for none.
	Group [16]byte
	// By is who made the volumes, as apfs_formatted_by has it ("newfs_apfs (3288.60.11.0.1)");
	// empty if not known.
	By string
	// KeyOSVersion is the release that made them, as a volume's cp_key_os_version_t has it
	// (KeyOSVersion).
	KeyOSVersion uint32
	Time         time.Time
}

// Added is a volume added: its index among the container's (its BSD slice is one more), and
// its object id.
type Added struct {
	Index int
	OID   uint64
}

// KeyOSVersion is a release's build ("26B131") as an APFS key's OS version has it: the major
// version in the top byte, the build letter in the next, the build number in the low two.
func KeyOSVersion(build string) (uint32, error) {
	var major, number uint32
	var letter byte
	i := 0
	for ; i < len(build) && build[i] >= '0' && build[i] <= '9'; i++ {
		major = major*10 + uint32(build[i]-'0')
	}
	if i == 0 || i == len(build) || build[i] < 'A' || build[i] > 'Z' || major > 0xff {
		return 0, fmt.Errorf("build %q is not of the form 26B131", build)
	}
	letter, i = build[i], i+1
	start := i
	for ; i < len(build) && build[i] >= '0' && build[i] <= '9'; i++ {
		number = number*10 + uint32(build[i]-'0')
	}
	if i == start || number > 0xffff {
		return 0, fmt.Errorf("build %q is not of the form 26B131", build)
	}
	// limit(unmeasured): a build's trailing letter (26A5288a) has no place in a key's OS version and is left out.
	return major<<24 | uint32(letter)<<16 | number, nil
}

// The objects of an empty volume, as newfs_apfs (3288.60.11.0.1, macOS 27.3) writes them, in
// the order it puts them on the disk: its object map, the map's tree, the extent-reference
// and snapshot-metadata trees, the file-system tree, the volume superblock.
const (
	volOmap = iota
	volOmapTree
	volExtentRef
	volSnapMeta
	volRoot
	volSuperblock
	volBlocks
)

// AddVolumes adds empty volumes to the container on base, a disk of size bytes whose first
// block is the container's, at its latest checkpoint and in its transaction: the container
// keeps the blocks and identifiers it had and is the same size. The volumes take the first
// unused indexes in the order given.
func AddVolumes(base io.ReaderAt, size int64, f Format, vols []Volume) (*Disk, []Added, error) {
	d := &Disk{base: base, size: size, blocks: map[uint64][]byte{}}
	c, err := openContainer(d)
	if err != nil {
		return nil, nil, err
	}
	leaf, leafAt, recs, err := c.omapLeaf()
	if err != nil {
		return nil, nil, fmt.Errorf("container object map: %w", err)
	}
	sb := slices.Clone(c.sb)
	maxFS := min(int(le.Uint32(sb[nxMaxFS:])), nxMaxVolumes)
	var free []int
	var system []uint64 // the system volumes' superblocks, by block
	for i := range maxFS {
		oid := le.Uint64(sb[nxFSOids+i*8:])
		if oid == 0 {
			free = append(free, i)
			continue
		}
		at, ok := lookup(recs, oid, c.xid)
		if !ok {
			return nil, nil, fmt.Errorf("volume %d (object %#x) is not in the container's object map", i, oid)
		}
		v, err := c.physicalVolume(at, oid)
		if err != nil {
			return nil, nil, err
		}
		if le.Uint16(v[fsRole:]) == RoleSystem {
			system = append(system, at)
		}
	}
	if len(free) < len(vols) {
		return nil, nil, fmt.Errorf("the container has room for %d more volumes, not %d", len(free), len(vols))
	}
	if f.Group != ([16]byte{}) && len(system) != 1 {
		return nil, nil, fmt.Errorf("a volume group needs one system volume, and the container has %d", len(system))
	}
	a, err := c.allocate(len(vols) * volBlocks)
	if err != nil {
		return nil, nil, err
	}
	nextOID := le.Uint64(sb[nxNextOID:])
	var added []Added
	for i, v := range vols {
		at := a.blocks[i*volBlocks : (i+1)*volBlocks]
		oid := nextOID
		nextOID += 2 // the superblock's, and the file-system tree's
		objs, err := emptyVolume(v, f, c.xid, uint32(free[i]), oid, at)
		if err != nil {
			return nil, nil, fmt.Errorf("volume %s: %w", v.Name, err)
		}
		for j, b := range objs {
			d.put(at[j], b)
		}
		le.PutUint64(sb[nxFSOids+free[i]*8:], oid)
		val := make([]byte, 16)
		le.PutUint32(val[4:], blockSize)
		le.PutUint64(val[8:], at[volSuperblock])
		recs = append(recs, record{omapKey(oid, c.xid), val})
		added = append(added, Added{free[i], oid})
	}
	for b, data := range a.changed {
		d.put(b, data)
	}
	if f.Group != ([16]byte{}) {
		// limit(unmeasured): a volume group is its volumes' apfs_volume_group_id, which macOS 27.3's APFS reads back as one (diskutil apfs listVolumeGroups); whether Apple's tools set more in either superblock when they make one was not read, as making one needs root.
		v, err := d.block(system[0])
		if err != nil {
			return nil, nil, err
		}
		copy(v[fsGroup:], f.Group[:])
		seal(v)
		d.put(system[0], v)
	}
	// The container's object map gains the volumes, in its one node.
	slices.SortFunc(recs, func(x, y record) int { return bytes.Compare(omapSortKey(x.key), omapSortKey(y.key)) })
	// A full table of contents grows by eight entries (BTREE_TOC_ENTRY_INCREMENT).
	// limit(unmeasured): a container object map's table of contents grows eight entries at a time when full, as Apple's APFS reference names the increment; no full one was seen.
	toc := int(le.Uint16(leaf[42:]))
	for len(recs)*4 > toc {
		toc += 8 * 4
	}
	node, err := leafNode(recs, true, toc, nil, le.Uint32(leaf[blockSize-infoSize:]))
	if err != nil {
		return nil, nil, fmt.Errorf("container object map: %w", err)
	}
	copy(node[8:32], leaf[8:32])
	le.PutUint16(node[34:], le.Uint16(leaf[34:]))
	seal(node)
	d.put(leafAt, node)
	// The checkpoint's superblock, and the copy at the start of the container.
	le.PutUint64(sb[nxNextOID:], nextOID)
	seal(sb)
	d.put(c.sbAt, sb)
	d.put(0, slices.Clone(sb))
	return d, added, nil
}

// physicalVolume is the volume superblock of object oid at block at.
func (c *container) physicalVolume(at, oid uint64) ([]byte, error) {
	if at == 0 || at >= c.blocks {
		return nil, fmt.Errorf("volume %#x at block %d of %d", oid, at, c.blocks)
	}
	v, err := c.d.block(at)
	if err != nil {
		return nil, err
	}
	if o, _, typ, _ := object(v); o != oid || typ&typeMask != typeFS || !bytes.Equal(v[32:36], []byte(types.APFS_MAGIC)) || !types.VerifyChecksum(v) {
		return nil, fmt.Errorf("volume %#x at block %d is not a whole volume superblock", oid, at)
	}
	return v, nil
}

// omapKey is an object map's key: an object, and a transaction.
func omapKey(oid, xid uint64) []byte {
	k := make([]byte, 16)
	le.PutUint64(k, oid)
	le.PutUint64(k[8:], xid)
	return k
}

// omapSortKey orders object map keys by object, then transaction.
func omapSortKey(k []byte) []byte {
	s := make([]byte, 16)
	for i := range 8 {
		s[i], s[8+i] = k[7-i], k[15-i]
	}
	return s
}

// Offsets in apfs_superblock_t.
const (
	fsIndex       = 36
	fsFeatures    = 40
	fsIncompat    = 56
	fsAllocCount  = 88
	fsCrypto      = 96
	fsRootType    = 116
	fsExtentType  = 120
	fsSnapType    = 124
	fsOmap        = 128
	fsRoot        = 136
	fsExtentRef   = 144
	fsSnapMeta    = 152
	fsNextObj     = 176
	fsUUID        = 240
	fsLastMod     = 256
	fsFlags       = 264
	fsFormattedBy = 272
	fsName        = 704
	fsNextDoc     = 960
	fsRole        = 964
	fsGroup       = 1008
	fsFextType    = 1040
	fsResType     = 1044
)

// The parts of an empty volume newfs_apfs writes.
const (
	featureHardlinkMaps = 0x2
	incompatCaseFold    = 0x1
	fsUnencrypted       = 0x1
	classF              = 6 // PROTECTION_CLASS_F: no protection, a key that does not persist
	firstFreeObj        = 16
	firstFreeDoc        = 3
	inodeNoRsrcFork     = 0x8000
	recInode            = 3
	recDirRec           = 9
	dtDir               = 4
	xfName              = 4
	xfDoNotCopy         = 0x2
	rootDir             = 2
	privateDir          = 3
	rootParent          = 1
)

// emptyVolume is the blocks of an empty volume at the blocks at, of transaction xid.
func emptyVolume(v Volume, f Format, xid uint64, index uint32, oid uint64, at []uint64) ([][]byte, error) {
	if len(v.Name) == 0 || len(v.Name) >= 256 || strings.IndexByte(v.Name, 0) >= 0 {
		return nil, fmt.Errorf("a volume name of %d bytes", len(v.Name))
	}
	if len(f.By) >= 32 {
		return nil, fmt.Errorf("a formatter's name of %d bytes", len(f.By))
	}
	rootOID := oid + 1
	now := uint64(f.Time.UnixNano())
	objs := make([][]byte, volBlocks)
	// The object map, which has only the file-system tree.
	om := make([]byte, blockSize)
	le.PutUint32(om[40:], physical|typeBtree)
	le.PutUint32(om[44:], physical|typeBtree)
	le.PutUint64(om[omapTree:], at[volOmapTree])
	header(om, at[volOmap], xid, physical|typeOmap, 0)
	objs[volOmap] = om
	val := make([]byte, 16)
	le.PutUint32(val[4:], blockSize)
	le.PutUint64(val[8:], at[volRoot])
	tree, err := leafNode([]record{{omapKey(rootOID, xid), val}}, true, 448, nil, 0x12)
	if err != nil {
		return nil, err
	}
	header(tree, at[volOmapTree], xid, physical|typeBtree, typeOmap)
	objs[volOmapTree] = tree
	for _, t := range []struct {
		slot int
		sub  uint32
	}{{volExtentRef, typeExtentRef}, {volSnapMeta, typeSnapMeta}} {
		n, err := leafNode(nil, false, 64, nil, 0x52)
		if err != nil {
			return nil, err
		}
		header(n, at[t.slot], xid, physical|typeBtree, t.sub)
		objs[t.slot] = n
	}
	// The file-system tree: the root directory and the private one, each in the root's parent.
	recs := []record{
		dirRecord(rootParent, "private-dir", privateDir, now),
		dirRecord(rootParent, "root", rootDir, now),
		inode(rootDir, "root", 0o040755, now),
		inode(privateDir, "private-dir", 0o040644, now),
	}
	root, err := leafNode(recs, false, 64, []int{1, 2, 0, 3}, 0x42)
	if err != nil {
		return nil, err
	}
	header(root, rootOID, xid, typeBtree, typeFSTree)
	objs[volRoot] = root
	// The superblock.
	sb := make([]byte, blockSize)
	copy(sb[32:], types.APFS_MAGIC)
	le.PutUint32(sb[fsIndex:], index)
	le.PutUint64(sb[fsFeatures:], featureHardlinkMaps)
	le.PutUint64(sb[fsIncompat:], incompatCaseFold)
	le.PutUint64(sb[fsAllocCount:], volBlocks-1)
	c := sb[fsCrypto:]
	le.PutUint16(c, 5) // the version of wrapped_meta_crypto_state_t
	le.PutUint32(c[8:], classF)
	le.PutUint32(c[12:], f.KeyOSVersion)
	le.PutUint16(c[16:], 1)
	le.PutUint32(sb[fsRootType:], typeBtree)
	le.PutUint32(sb[fsExtentType:], physical|typeBtree)
	le.PutUint32(sb[fsSnapType:], physical|typeBtree)
	le.PutUint64(sb[fsOmap:], at[volOmap])
	le.PutUint64(sb[fsRoot:], rootOID)
	le.PutUint64(sb[fsExtentRef:], at[volExtentRef])
	le.PutUint64(sb[fsSnapMeta:], at[volSnapMeta])
	le.PutUint64(sb[fsNextObj:], firstFreeObj)
	copy(sb[fsUUID:], v.UUID[:])
	le.PutUint64(sb[fsLastMod:], now)
	le.PutUint64(sb[fsFlags:], fsUnencrypted)
	if f.By != "" {
		copy(sb[fsFormattedBy:], f.By)
		le.PutUint64(sb[fsFormattedBy+32:], now)
		le.PutUint64(sb[fsFormattedBy+40:], xid)
	}
	copy(sb[fsName:], v.Name)
	le.PutUint32(sb[fsNextDoc:], firstFreeDoc)
	le.PutUint16(sb[fsRole:], v.Role)
	if v.InGroup {
		copy(sb[fsGroup:], f.Group[:])
	}
	le.PutUint32(sb[fsFextType:], physical|typeBtree)
	le.PutUint32(sb[fsResType:], physical|typeBtree)
	// limit(unmeasured): the fields after apfs_superblock_t's reserved_oid are as newfs_apfs of macOS 27.3 writes them in an empty volume of each role, not as the release's own; what they are is not known.
	le.PutUint64(sb[0x420:], xid)
	if v.Role != RoleSystem && v.Role != RolePreboot {
		le.PutUint32(sb[0x428:], 0x10)
	}
	le.PutUint32(sb[0x42c:], 2)
	le.PutUint64(sb[0x450:], 2)
	le.PutUint64(sb[0x460:], xid)
	le.PutUint64(sb[0x468:], 12)
	header(sb, oid, xid, typeFS, 0)
	objs[volSuperblock] = sb
	for _, b := range objs {
		seal(b)
	}
	return objs, nil
}

// dirRecord is a directory's record of its entry name, a directory, as of now.
func dirRecord(parent uint64, name string, id, now uint64) record {
	n := append([]byte(name), 0)
	key := make([]byte, 12+len(n))
	le.PutUint64(key, parent|recDirRec<<60)
	le.PutUint32(key[8:], nameHash(name)|uint32(len(n)))
	copy(key[12:], n)
	val := make([]byte, 18)
	le.PutUint64(val, id)
	le.PutUint64(val[8:], now)
	le.PutUint16(val[16:], dtDir)
	return record{key, val}
}

// inode is a directory's inode, of no children, named name in the root's parent.
func inode(id uint64, name string, mode uint16, now uint64) record {
	key := make([]byte, 8)
	le.PutUint64(key, id|recInode<<60)
	n := append([]byte(name), 0)
	pad := (len(n) + 7) &^ 7
	val := make([]byte, 92+4+4+pad)
	le.PutUint64(val, rootParent)
	le.PutUint64(val[8:], id)
	for i := range 4 { // created, modified, changed, accessed
		le.PutUint64(val[16+i*8:], now)
	}
	le.PutUint64(val[48:], inodeNoRsrcFork)
	le.PutUint32(val[64:], 1) // the write generation
	le.PutUint16(val[80:], mode)
	x := val[92:]
	le.PutUint16(x, 1)                  // one extended field,
	le.PutUint16(x[2:], uint16(pad))    // of so many bytes of data,
	x[4], x[5] = xfName, xfDoNotCopy    // the name,
	le.PutUint16(x[6:], uint16(len(n))) // of so many bytes
	copy(x[8:], n)
	return record{key, val}
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// nameHash is the hash of a name in a directory record's key, on a volume that ignores case:
// CRC-32C of its code points, case folded and decomposed, as 32-bit units; the name must be
// ASCII.
func nameHash(name string) uint32 {
	units := make([]byte, 4*len(name))
	for i := range len(name) {
		c := name[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		units[4*i] = c
	}
	return ^crc32.Checksum(units, castagnoli) << 10 & 0xfffffc00
}
