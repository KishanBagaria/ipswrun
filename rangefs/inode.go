package rangefs

import (
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"strings"

	apfs "github.com/KishanBagaria/go-apfs"
	"github.com/KishanBagaria/go-apfs/types"
)

type inodeFields struct {
	parent uint64
	links  uint32
	name   string
}

// Reader.StatID verifies the filesystem tree, including sealed child hashes,
// but its Info omits the parent, name and link count. A dedicated StatID
// reader keeps file contents and extent records out of this cache.
// Retain the fields for the whole leaf: later StatID calls for its other
// inodes can hit the reader's block cache without another ReadAt.
type inodeSource struct {
	io.ReaderAt
	reader *apfs.Reader
	fields map[uint64]inodeFields
}

func (v *apfsVolume) statID(id uint64) (apfs.Info, uint32, error) {
	// Bound retained metadata on large walks. Evict both caches together
	// so a block cache hit always has its corresponding fields.
	if v.inodes == nil || len(v.inodes.fields) >= 64*1024 {
		v.inodes = nil
		s := &inodeSource{ReaderAt: v.source}
		r, err := apfs.OpenReader(s, v.size)
		if err != nil {
			return apfs.Info{}, 0, err
		}
		s.reader, s.fields = r, make(map[uint64]inodeFields)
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
	fields, ok := v.inodes.fields[id]
	n := fields.links
	if !ok || n == 0 || n > 1<<31-1 {
		return apfs.Info{}, 0, fmt.Errorf("missing or invalid link count for APFS inode %d", id)
	}
	return info, n, nil
}

func (s *inodeSource) ReadAt(p []byte, off int64) (int, error) {
	n, err := s.ReaderAt.ReadAt(p, off)
	if s.reader != nil && n == len(p) {
		s.collectInodes(p)
	}
	return n, err
}

// APFS Reference: btree_node_phys_t, kvloc_t and j_inode_val_t.
// Keys grow from the end of the table, values back from the node's end
// (before btree_info_t in a root). Sealed nodes can have a zero header.
func (s *inodeSource) collectInodes(block []byte) {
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
			value := block[v : v+int(loc.Val.Len)]
			s.fields[key.GetID()] = inodeFields{parent: le.Uint64(value), links: le.Uint32(value[linkOffset:]), name: inodeName(value)}
		}
	}
}

// The extended fields after j_inode_val_t have a descriptor table
// followed by the values, each padded to an eight-byte boundary.
func inodeName(value []byte) string {
	if len(value) < 96 {
		return ""
	}
	le := binary.LittleEndian
	count := int(le.Uint16(value[92:]))
	pos := 96 + 4*count
	for i := range count {
		if pos > len(value) {
			return ""
		}
		field := value[96+i*4:]
		size := int(le.Uint16(field[2:]))
		if size > len(value)-pos {
			return ""
		}
		if field[0] == byte(types.INO_EXT_TYPE_NAME) {
			return strings.TrimSuffix(string(value[pos:pos+size]), "\x00")
		}
		pos += (size + 7) &^ 7
	}
	return ""
}

// SystemPath returns the system volume's stored path for an APFS
// object, or an empty string if absent. OTA entries have no object IDs.
func (m *Image) SystemPath(id uint64) (string, error) {
	if id == 0 || id > types.OBJ_ID_MASK || m.isOTA() {
		return "", nil
	}
	v, err := m.volume(FileSystem)
	if err != nil {
		return "", err
	}
	path, err := inodePath(id, func(number uint64) (inodeFields, error) {
		if _, _, err := v.statID(number); err != nil {
			return inodeFields{}, err
		}
		return v.inodes.fields[number], nil
	})
	if err != nil || path == "" {
		return "", err
	}
	// Reject stale names and hidden records that have no directory entry.
	entry, err := v.lookup(path)
	if err != nil || entry.ID != id {
		return "", err
	}
	return path, nil
}

func inodePath(id uint64, lookup func(uint64) (inodeFields, error)) (string, error) {
	var parts []string
	seen := map[uint64]bool{}
	for number := id; number != types.ROOT_DIR_INO_NUM; {
		if seen[number] || number == 0 || number > types.OBJ_ID_MASK {
			return "", fmt.Errorf("invalid APFS parent chain for inode %d", id)
		}
		seen[number] = true
		f, err := lookup(number)
		if err != nil {
			// The pinned reader represents a missing inode with an untyped error.
			if number == id && err.Error() == fmt.Sprintf("APFS inode %d has no inode record", id) {
				return "", nil
			}
			return "", err
		}
		if f.name == "" || f.name == "." || f.name == ".." || strings.ContainsAny(f.name, "/\x00") {
			return "", fmt.Errorf("invalid APFS name for inode %d", number)
		}
		parts = append(parts, f.name)
		number = f.parent
	}
	slices.Reverse(parts)
	return "/" + strings.Join(parts, "/"), nil
}
