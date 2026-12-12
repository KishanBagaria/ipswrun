package rangefs

import (
	"encoding/binary"
	"fmt"
	"io"

	apfs "github.com/blacktop/go-apfs"
	"github.com/blacktop/go-apfs/types"
)

// Reader.StatID verifies the filesystem tree, including sealed child hashes,
// but its Info omits the link count. Use a reader exclusively for StatID so
// no file contents, extent records or unverified data can supply a count.
// Retain the counts for the whole leaf: later StatID calls for its other
// inodes can hit the reader's block cache without another ReadAt.
type inodeSource struct {
	io.ReaderAt
	reader *apfs.Reader
	links  map[uint64]uint32
}

func (v *apfsVolume) statID(id uint64) (apfs.Info, uint32, error) {
	// Bound retained metadata on large walks. Evict both caches together
	// so a block cache hit always has its corresponding counts.
	if v.inodes == nil || len(v.inodes.links) >= 64*1024 {
		v.inodes = nil
		s := &inodeSource{ReaderAt: v.source}
		r, err := apfs.OpenReader(s, v.size)
		if err != nil {
			return apfs.Info{}, 0, err
		}
		s.reader, s.links = r, make(map[uint64]uint32)
		v.inodes = s
	}
	info, err := v.inodes.reader.StatID(id)
	if err != nil {
		// ReadAt precedes validation. Discard both caches on failure.
		v.inodes = nil
		return apfs.Info{}, 0, err
	}
	if info.Mode.IsDir() {
		return info, 0, nil // the on-disk field is a child count instead
	}
	n, ok := v.inodes.links[id]
	if !ok || n == 0 || n > 1<<31-1 {
		return apfs.Info{}, 0, fmt.Errorf("missing or invalid link count for APFS inode %d", id)
	}
	return info, n, nil
}

func (s *inodeSource) ReadAt(p []byte, off int64) (int, error) {
	n, err := s.ReaderAt.ReadAt(p, off)
	if s.reader != nil && n == len(p) {
		s.collectLinks(p)
	}
	return n, err
}

// APFS Reference: btree_node_phys_t, kvloc_t and j_inode_val_t.
// Keys grow from the end of the table, values back from the node's end
// (before btree_info_t in a root). Sealed nodes can have a zero header.
func (s *inodeSource) collectLinks(block []byte) {
	var header types.ObjPhysT
	var node types.BTreeNodePhysT
	le := binary.LittleEndian
	h, err := binary.Decode(block, le, &header)
	if err != nil || header != (types.ObjPhysT{}) && header.GetSubType() != types.OBJECT_TYPE_FSTREE {
		return
	}
	n, err := binary.Decode(block[h:], le, &node)
	if err != nil || node.Level != 0 || node.Flags&types.BTNODE_LEAF == 0 || node.Flags&types.BTNODE_FIXED_KV_SIZE != 0 {
		return
	}
	table := h + n + int(node.TableSpace.Off)
	keys := h + n + int(node.TableSpace.Len)
	end := len(block)
	if node.Flags&types.BTNODE_ROOT != 0 {
		end -= binary.Size(types.BTreeInfoT{})
	}
	if keys > end || table > keys || node.Nkeys > uint32((keys-table)/binary.Size(types.KVLocT{})) {
		return
	}
	for range node.Nkeys {
		var loc types.KVLocT
		width, err := binary.Decode(block[table:keys], le, &loc)
		if err != nil {
			return
		}
		table += width
		k, v := keys+int(loc.Key.Off), end-int(loc.Val.Off)
		if loc.Key.Len != 8 || k+8 > end || v < k+8 || v+int(loc.Val.Len) > end {
			continue
		}
		key := types.JKeyT{ObjIDAndType: le.Uint64(block[k:])}
		// Seven 64-bit fields precede the signed nchildren/nlink union.
		const linkOffset = 7 * 8
		if key.GetType() == types.APFS_TYPE_INODE && loc.Val.Len >= linkOffset+4 {
			s.links[key.GetID()] = le.Uint32(block[v+linkOffset:])
		}
	}
}
