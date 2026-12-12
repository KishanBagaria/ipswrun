package rangefs

import (
	"encoding/binary"
	"testing"

	"github.com/blacktop/go-apfs/types"
)

func TestInodeLeafCounts(t *testing.T) {
	le := binary.LittleEndian
	for _, variant := range []string{"ordinary", "sealed", "root"} {
		t.Run(variant, func(t *testing.T) {
			block := make([]byte, 4096)
			put := func(off int, value any) int {
				t.Helper()
				n, err := binary.Encode(block[off:], le, value)
				if err != nil {
					t.Fatal(err)
				}
				return off + n
			}
			header := types.ObjPhysT{Type: types.OBJECT_TYPE_BTREE_NODE, Subtype: types.OBJECT_TYPE_FSTREE}
			node := types.BTreeNodePhysT{Flags: types.BTNODE_LEAF, Nkeys: 2}
			end := len(block)
			switch variant {
			case "sealed":
				header = types.ObjPhysT{}
				node.Flags |= types.BTNODE_NOHEADER
			case "root":
				header.Type = types.OBJECT_TYPE_BTREE
				node.Flags |= types.BTNODE_ROOT
				end -= binary.Size(types.BTreeInfoT{})
			}
			node.TableSpace.Len = 16
			table := put(put(0, header), node)
			keys := table + 16
			var loc types.KVLocT
			for i := range 2 {
				loc.Key.Off, loc.Key.Len = uint16(i*8), 8
				loc.Val.Off, loc.Val.Len = uint16((i+1)*92), 92
				put(table+i*8, loc)
				le.PutUint64(block[keys+i*8:], uint64(types.APFS_TYPE_INODE)<<types.OBJ_TYPE_SHIFT|uint64(42+i))
				le.PutUint32(block[end-int(loc.Val.Off)+56:], uint32(10+i))
			}
			read := func(b []byte) map[uint64]uint32 {
				s := inodeSource{links: make(map[uint64]uint32)}
				s.collectLinks(b)
				return s.links
			}
			if got := read(block); len(got) != 2 || got[42] != 10 || got[43] != 11 {
				t.Fatalf("counts %v", got)
			}
			for _, n := range []int{0, 32, keys - 1, keys + 8} {
				if got := read(block[:n]); len(got) != 0 {
					t.Fatalf("truncated leaf %v", got)
				}
			}
			le.PutUint64(block[keys:], 42)
			loc.Val.Off = 65535
			put(table+8, loc)
			if got := read(block); len(got) != 0 {
				t.Fatalf("non-inode or invalid offset %v", got)
			}
		})
	}
}
