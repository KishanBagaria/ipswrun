package rangefs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	apfs "github.com/blacktop/go-apfs"
	"github.com/blacktop/go-apfs/types"
)

func TestAPFSVolumeNames(t *testing.T) {
	var header types.ObjPhysT
	header.Type = types.OBJECT_TYPE_FS
	var sb types.ApfsSuperblockT
	copy(sb.Magic[:], types.APFS_MAGIC)
	block := make([]byte, 4096)
	s := volumeSource{ReaderAt: bytes.NewReader(block), opening: true}
	read := func() {
		t.Helper()
		n, err := binary.Encode(block, binary.LittleEndian, header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := binary.Encode(block[n:], binary.LittleEndian, sb); err != nil {
			t.Fatal(err)
		}
		binary.LittleEndian.PutUint64(block, types.CreateChecksum(block[8:]))
		if _, err := s.ReadAt(make([]byte, len(block)), 0); err != nil {
			t.Fatal(err)
		}
	}
	sb.IncompatibleFeatures = types.APFS_INCOMPAT_NORMALIZATION_INSENSITIVE
	read()
	if !s.seen || !s.normalize || s.fold || s.conflict {
		t.Fatal("expected normalization without case folding")
	}
	s.opening = false
	sb.IncompatibleFeatures = types.APFS_INCOMPAT_CASE_INSENSITIVE
	read()
	if s.fold || s.conflict {
		t.Fatal("a later file read changed volume settings")
	}
	s.opening = true
	read()
	if !s.conflict || !s.fold || !s.normalize {
		t.Fatal("conflicting superblocks went undetected")
	}
}

func TestAPFSStoredName(t *testing.T) {
	entries := []apfs.Entry{{Name: "Cafe\u0301"}, {Name: "WebKit"}, {Name: "Straße"}, {Name: "가"}}
	for _, tc := range []struct {
		name string
		fold bool
		want string
	}{
		{"Café", false, "Cafe\u0301"},
		{"CAFÉ", false, ""},
		{"CAFÉ", true, "Cafe\u0301"},
		{"WebKit", false, "WebKit"},
		{"WebＫit", true, ""},
		{"STRAẞE", true, "Straße"},
		{"가", false, "가"},
	} {
		if got := storedName(entries, tc.name, tc.fold); got != tc.want {
			t.Errorf("%q fold=%v: got %q, want %q", tc.name, tc.fold, got, tc.want)
		}
	}
}

// Lookup returns the last parent on failure. A missing child must
// neither resolve to that parent nor hide an unreadable tree block.
func TestAPFSLookupErrors(t *testing.T) {
	parent := apfs.Entry{Name: "/", ID: types.ROOT_DIR_INO_NUM, Type: uint16(types.DT_DIR)}
	if got, err := lookupResult(parent, errors.New("APFS path component missing: child")); err != nil || got.ID != 0 {
		t.Fatalf("missing child returned %+v, %v", got, err)
	}
	for _, cause := range []error{ErrOfflineMiss, errors.New("APFS child hash mismatch")} {
		if _, err := lookupResult(parent, fmt.Errorf("read metadata: %w", cause)); !errors.Is(err, cause) {
			t.Fatalf("lost %v: %v", cause, err)
		}
	}
}
