package rangefs

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"testing"

	"github.com/KishanBagaria/go-apfs/pkg/disk/dmg"
	"github.com/blacktop/go-plist"
)

// Two one-sector blkx maps in reverse order. The first logical sector
// comes from the second half of the data fork, and vice versa.
func twoSectorDMG(t *testing.T) *dmg.DMG {
	t.Helper()
	block := func(start, offset uint64) []byte {
		// UDIF mish header (204 bytes) followed by one raw chunk.
		b := make([]byte, 204+40)
		copy(b, "mish")
		be := binary.BigEndian
		be.PutUint32(b[4:], 1)
		be.PutUint64(b[8:], start)
		be.PutUint64(b[16:], 1)
		be.PutUint32(b[200:], 1)
		be.PutUint32(b[204:], uint32(dmg.UNCOMPRESSED))
		be.PutUint64(b[220:], 1)
		be.PutUint64(b[228:], offset)
		be.PutUint64(b[236:], 512)
		return b
	}
	metadata, err := plist.Marshal(map[string]any{"resource-fork": map[string]any{
		"blkx": []map[string]any{{"Data": block(1, 0)}, {"Data": block(0, 512)}},
	}}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	var data bytes.Buffer
	data.Write(bytes.Repeat([]byte{'B'}, 512))
	data.Write(bytes.Repeat([]byte{'A'}, 512))
	data.Write(metadata)
	footer := dmg.UDIFResourceFile{SectorCount: 2, DataForkLength: 1024, PlistOffset: 1024, PlistLength: uint64(len(metadata))}
	copy(footer.Signature[:], "koly")
	if err := binary.Write(&data, binary.BigEndian, footer); err != nil {
		t.Fatal(err)
	}
	d, err := dmg.NewDMG(io.NewSectionReader(bytes.NewReader(data.Bytes()), 0, int64(data.Len())))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestSystemDisk(t *testing.T) {
	d := twoSectorDMG(t)
	r, err := udifDisk(d)
	if err != nil {
		t.Fatal(err)
	}
	v := &apfsVolume{disk: r, source: &d.Partitions[0], size: 512}
	m := &Image{archive: &zip.Reader{}, volumes: map[string]*apfsVolume{FileSystem: v}}
	for range 2 {
		disk, err := m.SystemDisk()
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 4)
		if n, err := disk.Read(b); n != 4 || err != nil || string(b) != "AAAA" || disk.Size() != 1024 {
			t.Fatalf("start: %d %v %q size %d", n, err, b, disk.Size())
		}
		if n, err := disk.ReadAt(b, 510); n != 4 || err != nil || string(b) != "AABB" {
			t.Fatalf("split read: %d %v %q", n, err, b)
		}
		if n, err := disk.ReadAt(b, 1022); n != 2 || !errors.Is(err, io.EOF) || string(b[:n]) != "BB" {
			t.Fatalf("short read: %d %v %q", n, err, b)
		}
		for _, off := range []int64{-1, 1024, math.MaxInt64} {
			if n, err := disk.ReadAt(b, off); n != 0 || err == nil {
				t.Fatalf("offset %d: %d %v", off, n, err)
			}
		}
	}
	if d.Partitions[0].StartSector != 1 {
		t.Fatal("whole disk reordered filesystem's block map")
	}
}

func TestSystemDiskUnavailable(t *testing.T) {
	for _, m := range []*Image{{aa: &aaArchive{}}, {archive: &zip.Reader{}, otaChunks: []otaChunk{{}}}} {
		if _, err := m.SystemDisk(); err == nil {
			t.Error("OTA exposed a full disk")
		}
	}
	for _, tc := range []struct {
		name                string
		first, second, size uint64
	}{
		{"overlap", 0, 0, 2}, {"gap", 0, 2, 3}, {"short", 0, 1, 3},
		{"outside", 0, 1, 1}, {"overflow", 0, 1, math.MaxUint64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := twoSectorDMG(t)
			d.Partitions[0].StartSector, d.Partitions[1].StartSector = tc.first, tc.second
			d.Footer.SectorCount = tc.size
			if _, err := udifDisk(d); err == nil {
				t.Fatal("invalid map accepted")
			}
		})
	}
}
