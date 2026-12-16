package apfsdisk

import (
	"encoding/binary"
	"fmt"
)

var le = binary.LittleEndian

// The parts of a B-tree node (btree_node_phys_t) this package reads and writes.
const (
	nodeRoot  = 0x1
	nodeLeaf  = 0x2
	nodeFixed = 0x4

	nodeHeader = 56 // obj_phys_t, then flags, level, count and the four nloc_t
	infoSize   = 40 // btree_info_t, at the end of a root node
	noFree     = 0xffff
)

// record is one key and value of a node, in the order the tree sorts them.
type record struct{ key, val []byte }

// readNode is the records of a leaf node that is also its tree's root, whether its
// keys and values are of fixed size (16 bytes each, as an object map's are) or not.
func readNode(b []byte) (fixed bool, recs []record, err error) {
	flags, level, count := le.Uint16(b[32:]), le.Uint16(b[34:]), int(le.Uint32(b[36:]))
	if flags&(nodeRoot|nodeLeaf) != nodeRoot|nodeLeaf || level != 0 {
		return false, nil, fmt.Errorf("a B-tree of more than one node (flags %#x, level %d)", flags, level)
	}
	fixed = flags&nodeFixed != 0
	tocOff, tocLen := int(le.Uint16(b[40:])), int(le.Uint16(b[42:]))
	keys := nodeHeader + tocOff + tocLen
	vals := len(b) - infoSize
	entry := 8
	if fixed {
		entry = 4
	}
	if count*entry > tocLen || keys > vals {
		return false, nil, fmt.Errorf("a B-tree node of %d records in a table of %d bytes", count, tocLen)
	}
	for i := range count {
		t := b[nodeHeader+tocOff+i*entry:]
		var ko, kl, vo, vl int
		if fixed {
			ko, kl, vo, vl = int(le.Uint16(t)), 16, int(le.Uint16(t[2:])), 16
		} else {
			ko, kl, vo, vl = int(le.Uint16(t)), int(le.Uint16(t[2:])), int(le.Uint16(t[4:])), int(le.Uint16(t[6:]))
		}
		if vo == noFree || keys+ko+kl > vals || vo > vals-keys || vl > vo {
			return false, nil, fmt.Errorf("B-tree record %d out of its node", i)
		}
		recs = append(recs, record{b[keys+ko : keys+ko+kl], b[vals-vo : vals-vo+vl]})
	}
	return fixed, recs, nil
}

// leafNode is a root leaf node of the records, in the order given (which is the tree's),
// with a table of contents of tocLen bytes. The keys and the values are laid out in the
// order place gives, the order they were put in the node, as newfs_apfs lays them out; nil
// is the tree's order. The node's own header is left for the caller, and its B-tree
// information (flags, the largest key and value) is written at its end.
func leafNode(recs []record, fixed bool, tocLen int, place []int, treeFlags uint32) ([]byte, error) {
	b := make([]byte, blockSize)
	flags := uint16(nodeRoot | nodeLeaf)
	entry := 8
	if fixed {
		flags |= nodeFixed
		entry = 4
	}
	if len(recs)*entry > tocLen {
		return nil, fmt.Errorf("%d records in a table of %d bytes", len(recs), tocLen)
	}
	if place == nil {
		place = make([]int, len(recs))
		for i := range place {
			place[i] = i
		}
	}
	keys, vals := nodeHeader+tocLen, blockSize-infoSize
	koff, voff := make([]int, len(recs)), make([]int, len(recs))
	kused, vused, longK, longV := 0, 0, 0, 0
	for _, i := range place {
		r := recs[i]
		koff[i] = kused
		kused += len(r.key)
		vused += len(r.val)
		voff[i] = vused
		longK, longV = max(longK, len(r.key)), max(longV, len(r.val))
	}
	if keys+kused > vals-vused {
		return nil, fmt.Errorf("%d records do not fit in one node", len(recs))
	}
	le.PutUint16(b[32:], flags)
	le.PutUint32(b[36:], uint32(len(recs)))
	le.PutUint16(b[42:], uint16(tocLen))
	le.PutUint16(b[44:], uint16(kused))
	le.PutUint16(b[46:], uint16(vals-keys-kused-vused))
	le.PutUint16(b[48:], noFree)
	le.PutUint16(b[52:], noFree)
	for i, r := range recs {
		t := b[nodeHeader+i*entry:]
		if fixed {
			if len(r.key) != 16 || len(r.val) != 16 {
				return nil, fmt.Errorf("a record of %d+%d bytes in a node of 16-byte keys and values", len(r.key), len(r.val))
			}
			le.PutUint16(t, uint16(koff[i]))
			le.PutUint16(t[2:], uint16(voff[i]))
		} else {
			le.PutUint16(t, uint16(koff[i]))
			le.PutUint16(t[2:], uint16(len(r.key)))
			le.PutUint16(t[4:], uint16(voff[i]))
			le.PutUint16(t[6:], uint16(len(r.val)))
		}
		copy(b[keys+koff[i]:], r.key)
		copy(b[vals-voff[i]:], r.val)
	}
	info := b[blockSize-infoSize:]
	le.PutUint32(info, treeFlags)
	le.PutUint32(info[4:], blockSize)
	if fixed {
		le.PutUint32(info[8:], 16)
		le.PutUint32(info[12:], 16)
	}
	le.PutUint32(info[16:], uint32(longK))
	le.PutUint32(info[20:], uint32(longV))
	le.PutUint64(info[24:], uint64(len(recs)))
	le.PutUint64(info[32:], 1)
	return b, nil
}
