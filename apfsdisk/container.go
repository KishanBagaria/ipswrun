package apfsdisk

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"github.com/blacktop/go-apfs/types"
)

// Object types and storage (obj_phys_t's o_type), and the parts of nx_superblock_t,
// spaceman_phys_t and omap_phys_t read and written here.
const (
	typeNX        = 0x01
	typeBtree     = 0x02
	typeNode      = 0x03
	typeSpaceman  = 0x05
	typeCAB       = 0x06
	typeCIB       = 0x07
	typeOmap      = 0x0b
	typeCPMap     = 0x0c
	typeFS        = 0x0d
	typeFSTree    = 0x0e
	typeExtentRef = 0x0f
	typeSnapMeta  = 0x10
	typeFreeQueue = 0x09
	physical      = 0x40000000
	ephemeral     = 0x80000000
	typeMask      = 0xffff

	nxBlockSize   = 36
	nxBlockCount  = 40
	nxNextOID     = 88
	nxDescBlocks  = 104
	nxDescBase    = 112
	nxDataBlocks  = 108
	nxDataBase    = 120
	nxDescIndex   = 136
	nxDescLen     = 140
	nxSpaceman    = 152
	nxOmap        = 160
	nxMaxFS       = 180
	nxFSOids      = 184
	nxMaxVolumes  = 100
	cpmLast       = 1
	omapTree      = 48
	smDev0        = 48
	smChunkCount  = smDev0 + 8
	smCIBCount    = smDev0 + 16
	smCABCount    = smDev0 + 20
	smFreeCount   = smDev0 + 24
	smAddrOffset  = smDev0 + 32
	smIPBlocks    = 152
	smIPBase      = 176
	smFreeQueues  = 200
	freeQueueSize = 40
)

// container is the latest checkpoint of a container on a disk.
type container struct {
	d         *Disk
	sb        []byte // the checkpoint's superblock
	sbAt      uint64 // where in the checkpoint descriptor area it is
	xid       uint64
	blocks    uint64
	ephemeral map[uint64]uint64 // the checkpoint's ephemeral objects, by object id
	reserved  [][2]uint64       // ranges of blocks never to be given out: the checkpoint areas and the internal pool
}

func object(b []byte) (oid, xid uint64, typ, sub uint32) {
	return le.Uint64(b[8:]), le.Uint64(b[16:]), le.Uint32(b[24:]), le.Uint32(b[28:])
}

func seal(b []byte) { le.PutUint64(b, types.CreateChecksum(b[8:])) }

func header(b []byte, oid, xid uint64, typ, sub uint32) {
	le.PutUint64(b[8:], oid)
	le.PutUint64(b[16:], xid)
	le.PutUint32(b[24:], typ)
	le.PutUint32(b[28:], sub)
}

// openContainer finds the container's latest checkpoint whose superblock and map are whole.
func openContainer(d *Disk) (*container, error) {
	first, err := d.block(0)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(first[32:36], []byte(types.NX_MAGIC)) {
		return nil, errors.New("no APFS container at the start of the disk")
	}
	if bs := le.Uint32(first[nxBlockSize:]); bs != blockSize {
		return nil, fmt.Errorf("an APFS container of %d-byte blocks", bs)
	}
	descBlocks, descBase := le.Uint32(first[nxDescBlocks:]), le.Uint64(first[nxDescBase:])
	if descBlocks>>31 != 0 || le.Uint32(first[nxDataBlocks:])>>31 != 0 {
		return nil, errors.New("an APFS container whose checkpoint areas are not contiguous")
	}
	c := &container{d: d}
	for i := range uint64(descBlocks) {
		b, err := d.block(descBase + i)
		if err != nil {
			return nil, err
		}
		_, xid, typ, _ := object(b)
		if typ&typeMask != typeNX || !bytes.Equal(b[32:36], []byte(types.NX_MAGIC)) || !types.VerifyChecksum(b) || c.sb != nil && xid <= c.xid {
			continue
		}
		mapped, err := checkpointMap(d, b, descBase, uint64(descBlocks))
		if err != nil {
			continue // a checkpoint not written whole: the one before it is the container's
		}
		c.sb, c.sbAt, c.xid, c.ephemeral = b, descBase+i, xid, mapped
	}
	if c.sb == nil {
		return nil, errors.New("an APFS container with no whole checkpoint")
	}
	c.blocks = le.Uint64(c.sb[nxBlockCount:])
	if c.blocks > uint64(d.size/blockSize) {
		return nil, fmt.Errorf("an APFS container of %d blocks on a disk of %d", c.blocks, d.size/blockSize)
	}
	c.reserved = [][2]uint64{
		{descBase, uint64(descBlocks)},
		{le.Uint64(c.sb[nxDataBase:]), uint64(le.Uint32(c.sb[nxDataBlocks:]))},
	}
	return c, nil
}

// checkpointMap is the ephemeral objects of the checkpoint whose superblock is sb: the maps
// written in the descriptor area just before it.
func checkpointMap(d *Disk, sb []byte, base, count uint64) (map[uint64]uint64, error) {
	index, length := uint64(le.Uint32(sb[nxDescIndex:])), uint64(le.Uint32(sb[nxDescLen:]))
	if length < 2 || length > count || index >= count {
		return nil, errors.New("a checkpoint of no map")
	}
	_, xid, _, _ := object(sb)
	mapped := map[uint64]uint64{}
	for i := range length - 1 {
		b, err := d.block(base + (index+i)%count)
		if err != nil {
			return nil, err
		}
		_, mxid, typ, _ := object(b)
		if typ&typeMask != typeCPMap || mxid != xid || !types.VerifyChecksum(b) {
			return nil, errors.New("a checkpoint whose map is not whole")
		}
		n := le.Uint32(b[36:])
		if 40+int(n)*40 > blockSize {
			return nil, errors.New("a checkpoint map of too many entries")
		}
		for j := range n {
			m := b[40+j*40:]
			mapped[le.Uint64(m[24:])] = le.Uint64(m[32:])
		}
		if le.Uint32(b[32:])&cpmLast != 0 {
			return mapped, nil
		}
	}
	return nil, errors.New("a checkpoint map with no last block")
}

// ephemeralObject is the checkpoint's ephemeral object oid, and where it is.
func (c *container) ephemeralObject(oid uint64, want uint32) ([]byte, uint64, error) {
	at, ok := c.ephemeral[oid]
	if !ok {
		return nil, 0, fmt.Errorf("the checkpoint has no object %#x", oid)
	}
	b, err := c.d.block(at)
	if err != nil {
		return nil, 0, err
	}
	if o, _, typ, _ := object(b); o != oid || typ&typeMask != want || !types.VerifyChecksum(b) {
		return nil, 0, fmt.Errorf("ephemeral object %#x at block %d is not whole", oid, at)
	}
	return b, at, nil
}

// physicalObject is the object at block at, of the type wanted, checked.
func (c *container) physicalObject(at uint64, want uint32) ([]byte, error) {
	if at == 0 || at >= c.blocks {
		return nil, fmt.Errorf("an object at block %d of %d", at, c.blocks)
	}
	b, err := c.d.block(at)
	if err != nil {
		return nil, err
	}
	if oid, _, typ, _ := object(b); oid != at || typ&typeMask != want || !types.VerifyChecksum(b) {
		return nil, fmt.Errorf("the object at block %d is not a whole one of type %#x", at, want)
	}
	return b, nil
}

// allocation is free blocks taken from the space manager, and the blocks of its own it changed.
type allocation struct {
	blocks  []uint64
	changed map[uint64][]byte
}

// allocate takes n free blocks from the main device of the space manager, as its bitmaps say,
// outside the checkpoint areas, the internal pool and the blocks its free queues hold yet. It
// counts them in the chunks' and the device's free counts.
func (c *container) allocate(n int) (*allocation, error) {
	sm, smAt, err := c.ephemeralObject(le.Uint64(c.sb[nxSpaceman:]), typeSpaceman)
	if err != nil {
		return nil, fmt.Errorf("space manager: %w", err)
	}
	reserved := append(slices.Clone(c.reserved), [2]uint64{le.Uint64(sm[smIPBase:]), le.Uint64(sm[smIPBlocks:])})
	for q := range 3 {
		fq := sm[smFreeQueues+q*freeQueueSize:]
		if tree := le.Uint64(fq[8:]); tree != 0 {
			if reserved, err = c.freeQueue(tree, reserved, 0); err != nil {
				return nil, fmt.Errorf("free queue %d: %w", q, err)
			}
		}
	}
	isReserved := func(b uint64) bool {
		for _, r := range reserved {
			if b >= r[0] && b-r[0] < r[1] {
				return true
			}
		}
		return false
	}
	// The addresses of the chunk-info blocks, or of the blocks of their addresses.
	cibs, cabs := le.Uint32(sm[smCIBCount:]), le.Uint32(sm[smCABCount:])
	off := int(le.Uint32(sm[smAddrOffset:]))
	count := cibs
	if cabs > 0 {
		count = cabs
	}
	if off+int(count)*8 > blockSize {
		return nil, errors.New("space manager addresses out of its block")
	}
	var cibAt []uint64
	for i := range count {
		a := le.Uint64(sm[off+int(i)*8:])
		if cabs == 0 {
			cibAt = append(cibAt, a)
			continue
		}
		cab, err := c.physicalObject(a, typeCAB)
		if err != nil {
			return nil, err
		}
		k := le.Uint32(cab[36:])
		if 40+int(k)*8 > blockSize {
			return nil, errors.New("a chunk-info address block of too many entries")
		}
		for j := range k {
			cibAt = append(cibAt, le.Uint64(cab[40+j*8:]))
		}
	}
	a := &allocation{changed: map[uint64][]byte{}}
	for _, at := range cibAt {
		cib, err := c.physicalObject(at, typeCIB)
		if err != nil {
			return nil, err
		}
		k := le.Uint32(cib[36:])
		if 40+int(k)*32 > blockSize {
			return nil, errors.New("a chunk-info block of too many entries")
		}
		changed := false
		for j := range k {
			ci := cib[40+j*32:]
			first, total, free, bitmapAt := le.Uint64(ci[8:]), le.Uint32(ci[16:]), le.Uint32(ci[20:]), le.Uint64(ci[24:])
			if free == 0 || bitmapAt == 0 || total > blockSize*8 {
				continue // a full chunk, or one with no bitmap yet, whose blocks are left alone
			}
			bm, err := c.d.block(bitmapAt)
			if err != nil {
				return nil, err
			}
			took := uint32(0)
			for i := uint32(0); i < total && len(a.blocks) < n; i++ {
				b := first + uint64(i)
				if bm[i/8]&(1<<(i%8)) != 0 || b == 0 || b >= c.blocks || isReserved(b) {
					continue
				}
				bm[i/8] |= 1 << (i % 8)
				a.blocks = append(a.blocks, b)
				took++
			}
			if took == 0 {
				continue
			}
			if took > free {
				return nil, fmt.Errorf("chunk at block %d has more free blocks in its bitmap than it counts", first)
			}
			a.changed[bitmapAt] = bm
			le.PutUint32(ci[20:], free-took)
			changed = true
			if len(a.blocks) == n {
				break
			}
		}
		if changed {
			seal(cib)
			a.changed[at] = cib
		}
		if len(a.blocks) == n {
			break
		}
	}
	if len(a.blocks) < n {
		return nil, fmt.Errorf("the container has fewer than %d free blocks", n)
	}
	if le.Uint64(sm[smFreeCount:]) < uint64(n) {
		return nil, errors.New("the space manager counts fewer free blocks than its bitmaps have")
	}
	le.PutUint64(sm[smFreeCount:], le.Uint64(sm[smFreeCount:])-uint64(n))
	seal(sm)
	a.changed[smAt] = sm
	return a, nil
}

// freeQueue adds to reserved the blocks a free queue's tree (an ephemeral one, whose keys are a
// transaction and a first block and whose values are how many blocks, one where there is none)
// holds.
func (c *container) freeQueue(oid uint64, reserved [][2]uint64, depth int) ([][2]uint64, error) {
	if depth > 8 {
		return nil, errors.New("a free queue too deep")
	}
	b, _, err := c.ephemeralObject(oid, typeBtree)
	if err != nil {
		if b, _, err = c.ephemeralObject(oid, typeNode); err != nil {
			return nil, err
		}
	}
	flags, level, count := le.Uint16(b[32:]), le.Uint16(b[34:]), int(le.Uint32(b[36:]))
	tocOff, tocLen := int(le.Uint16(b[40:])), int(le.Uint16(b[42:]))
	keys, vals := nodeHeader+tocOff+tocLen, blockSize
	if flags&nodeRoot != 0 {
		vals -= infoSize
	}
	if flags&nodeFixed == 0 || count*4 > tocLen || keys > vals {
		return nil, errors.New("a free-queue node not of fixed-size records")
	}
	for i := range count {
		t := b[nodeHeader+tocOff+i*4:]
		ko, vo := int(le.Uint16(t)), int(le.Uint16(t[2:]))
		if keys+ko+16 > vals {
			return nil, errors.New("a free-queue key out of its node")
		}
		first := le.Uint64(b[keys+ko+8:])
		if level > 0 {
			if vo == noFree || vo < 8 || vo > vals-keys {
				return nil, errors.New("a free-queue index entry with no child")
			}
			if reserved, err = c.freeQueue(le.Uint64(b[vals-vo:]), reserved, depth+1); err != nil {
				return nil, err
			}
			continue
		}
		n := uint64(1)
		if vo != noFree {
			if vo < 8 || vo > vals-keys {
				return nil, errors.New("a free-queue value out of its node")
			}
			n = le.Uint64(b[vals-vo:])
		}
		reserved = append(reserved, [2]uint64{first, n})
	}
	return reserved, nil
}

// omapLeaf is the one node of the container's object map's tree, where it is, and its records.
func (c *container) omapLeaf() (leaf []byte, leafAt uint64, recs []record, err error) {
	omap, err := c.physicalObject(le.Uint64(c.sb[nxOmap:]), typeOmap)
	if err != nil {
		return
	}
	leafAt = le.Uint64(omap[omapTree:])
	if leaf, err = c.physicalObject(leafAt, typeBtree); err != nil {
		return
	}
	var fixed bool
	if fixed, recs, err = readNode(leaf); err == nil && !fixed {
		err = errors.New("an object map whose records are not of fixed size")
	}
	return
}

// lookup is where the omap of records, in the tree's order, has object oid as of transaction
// xid: none, where its latest record by then is a deletion (OMAP_VAL_DELETED).
func lookup(recs []record, oid, xid uint64) (uint64, bool) {
	var at uint64
	var found bool
	for _, r := range recs {
		if le.Uint64(r.key) == oid && le.Uint64(r.key[8:]) <= xid {
			found = le.Uint32(r.val)&1 == 0
			at = le.Uint64(r.val[8:])
		}
	}
	if !found {
		return 0, false
	}
	return at, true
}
