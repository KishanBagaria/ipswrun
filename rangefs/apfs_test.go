package rangefs

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	apfs "github.com/KishanBagaria/go-apfs"
	"github.com/KishanBagaria/go-apfs/types"
)

func observeSuperblock(t *testing.T, s *volumeSource, sb types.ApfsSuperblockT) {
	t.Helper()
	var header types.ObjPhysT
	header.Type = types.OBJECT_TYPE_FS
	copy(sb.Magic[:], types.APFS_MAGIC)
	block := make([]byte, 4096)
	n, err := binary.Encode(block, binary.LittleEndian, header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := binary.Encode(block[n:], binary.LittleEndian, sb); err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint64(block, types.CreateChecksum(block[8:]))
	s.ReaderAt = bytes.NewReader(block)
	if _, err := s.ReadAt(make([]byte, len(block)), 0); err != nil {
		t.Fatal(err)
	}
}

func TestAPFSVolumeNames(t *testing.T) {
	var sb types.ApfsSuperblockT
	s := volumeSource{opening: true}
	sb.IncompatibleFeatures = types.APFS_INCOMPAT_NORMALIZATION_INSENSITIVE
	observeSuperblock(t, &s, sb)
	if !s.seen || !s.normalize || s.fold || s.conflict {
		t.Fatal("expected normalization without case folding")
	}
	s.opening = false
	sb.IncompatibleFeatures = types.APFS_INCOMPAT_CASE_INSENSITIVE
	observeSuperblock(t, &s, sb)
	if s.fold || s.conflict {
		t.Fatal("a later file read changed volume settings")
	}
	s.opening = true
	observeSuperblock(t, &s, sb)
	if !s.conflict || !s.fold || !s.normalize {
		t.Fatal("conflicting superblocks went undetected")
	}
}

func TestSystemVolume(t *testing.T) {
	var sb types.ApfsSuperblockT
	sb.VolumeUUID = types.UUID{1, 2, 3, 4, 5}
	copy(sb.VolumeName[:], "Café\x00trailing")
	v := &apfsVolume{}
	m := &Image{archive: &zip.Reader{}, volumes: map[string]*apfsVolume{FileSystem: v}}
	s := volumeSource{opening: true}
	observeSuperblock(t, &s, sb)
	v.info = s.info
	if got, err := m.SystemVolume(); err != nil || got.UUID != sb.VolumeUUID || got.Name != "Café" {
		t.Fatalf("system volume: %+v, %v", got, err)
	}
	for _, change := range []func(*types.ApfsSuperblockT){
		func(b *types.ApfsSuperblockT) { b.VolumeUUID[0]++ },
		func(b *types.ApfsSuperblockT) { b.VolumeName[0]++ },
	} {
		conflicting, other := s, sb
		change(&other)
		observeSuperblock(t, &conflicting, other)
		observeSuperblock(t, &conflicting, sb)
		v.info = conflicting.info
		if _, err := m.SystemVolume(); err == nil || conflicting.conflict {
			t.Fatal("ambiguous identity should fail only the volume metadata query")
		}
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
