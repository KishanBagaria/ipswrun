package rangefs

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sync"

	"github.com/KishanBagaria/go-apfs/pkg/disk/dmg"
	"github.com/KishanBagaria/go-apfs/pkg/disk/gpt"
)

// SystemVolumeInfo identifies the APFS volume that supplies FileSystem.
type SystemVolumeInfo struct {
	UUID [16]byte
	Name string
}

// SystemVolume returns the identity of the selected APFS volume, distinct
// from that of the enclosing container or a volume group.
func (m *Image) SystemVolume() (SystemVolumeInfo, error) {
	if m.isOTA() || m.archive == nil {
		return SystemVolumeInfo{}, errors.New("restore archive has no system volume superblock")
	}
	v, err := m.volume(FileSystem)
	if err != nil {
		return SystemVolumeInfo{}, err
	}
	if v.info.UUID == [16]byte{} || v.info.Name == "" {
		return SystemVolumeInfo{}, errors.New("cannot determine APFS system volume identity")
	}
	return v.info, nil
}

// SystemDisk reads the unwrapped system disk image including its partition
// table, if any. The caller has an independent cursor until Image.Close.
// OTAs provide files rather than the sectors of a system disk.
func (m *Image) SystemDisk() (*io.SectionReader, error) {
	if m.isOTA() || m.archive == nil {
		return nil, errors.New("restore archive has no system disk image")
	}
	v, err := m.volume(FileSystem)
	if err != nil {
		return nil, err
	}
	if v.diskErr != nil {
		return nil, v.diskErr
	}
	disk := *v.disk
	return &disk, nil
}

// DMG.ReadAt addresses only the selected filesystem. The UDIF block
// maps also describe the partition tables and the rest of the disk.
type udifReader struct {
	mu    sync.Mutex // Partition.ReadAt initializes its decompression cache lazily
	parts []*dmg.Partition
}

func udifDisk(d *dmg.DMG) (*io.SectionReader, error) {
	if d.Footer.SectorCount == 0 || d.Footer.SectorCount > math.MaxInt64/gpt.SectorSize {
		return nil, errors.New("invalid UDIF disk size")
	}
	r := &udifReader{}
	for i := range d.Partitions {
		if p := &d.Partitions[i]; p.SectorCount != 0 {
			r.parts = append(r.parts, p)
		}
	}
	slices.SortFunc(r.parts, func(a, b *dmg.Partition) int { return cmp.Compare(a.StartSector, b.StartSector) })
	var next uint64
	for _, p := range r.parts {
		if p.StartSector != next || p.SectorCount > d.Footer.SectorCount-next {
			return nil, fmt.Errorf("invalid UDIF map at sector %d: block %q spans %d+%d", next, p.Name, p.StartSector, p.SectorCount)
		}
		next += p.SectorCount
	}
	if next != d.Footer.SectorCount {
		return nil, fmt.Errorf("incomplete UDIF map at sector %d", next)
	}
	return io.NewSectionReader(r, 0, int64(d.GetSize())), nil
}

func (r *udifReader) ReadAt(buf []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative UDIF disk offset")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, p := range r.parts {
		start := int64(p.StartSector * gpt.SectorSize)
		end := start + int64(p.SectorCount*gpt.SectorSize)
		if off >= end {
			continue
		}
		want := int(min(int64(len(buf)-n), end-off))
		got, err := p.ReadAt(buf[n:n+want], off-start)
		n += got
		if err != nil {
			return n, err
		}
		if got != want {
			return n, io.ErrUnexpectedEOF
		}
		if n == len(buf) {
			return n, nil
		}
		off += int64(got)
	}
	return n, io.EOF
}
