package rangefs

import (
	"encoding/binary"
	"fmt"
	"io"
	"testing"

	"github.com/KishanBagaria/go-apfs/types"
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
			read := func(b []byte) map[uint64]inodeFields {
				s := inodeSource{fields: make(map[uint64]inodeFields)}
				s.collectInodes(b)
				return s.fields
			}
			if got := read(block); len(got) != 2 || got[42].links != 10 || got[43].links != 11 {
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

func TestInodeName(t *testing.T) {
	// A one-byte value preceding the name consumes eight bytes.
	value := make([]byte, 120)
	value[92] = 2
	value[98] = 1
	value[100] = byte(types.INO_EXT_TYPE_NAME)
	value[102] = 5
	copy(value[112:], "name\x00")
	if got := inodeName(value); got != "name" {
		t.Fatalf("name %q", got)
	}
	for n := range 117 {
		if got := inodeName(value[:n]); got != "" {
			t.Fatalf("length %d: %q", n, got)
		}
	}
}

func TestInodePath(t *testing.T) {
	fields := map[uint64]inodeFields{
		42: {name: "dir", parent: types.ROOT_DIR_INO_NUM},
		43: {name: "file", parent: 42},
		44: {name: "loop", parent: 44},
		45: {name: "..", parent: 42},
		46: {name: "hidden/name", parent: 42},
		47: {name: "dangling", parent: 48},
	}
	lookup := func(id uint64) (inodeFields, error) {
		if id == 49 {
			return inodeFields{}, io.ErrUnexpectedEOF
		}
		if f, ok := fields[id]; ok {
			return f, nil
		}
		return inodeFields{}, fmt.Errorf("APFS inode %d has no inode record", id)
	}
	for id, want := range map[uint64]string{2: "/", 42: "/dir", 43: "/dir/file", 48: ""} {
		if got, err := inodePath(id, lookup); err != nil || got != want {
			t.Errorf("%d: %q %v, want %q", id, got, err, want)
		}
	}
	for _, id := range []uint64{44, 45, 46, 47, 49} {
		if got, err := inodePath(id, lookup); err == nil || got != "" {
			t.Errorf("%d: %q %v, expected error", id, got, err)
		}
	}
}
