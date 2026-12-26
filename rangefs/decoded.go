package rangefs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"path/filepath"
	"sync"
)

const (
	decodedBlock   = 16 << 10 // how much of a file is kept at once: a page, which is what guests mostly read
	decodedRecord  = decodedBlock + 4
	decodedMinSize = 8 << 20 // a smaller file is decoded each time

	flagCompressed = 0x20 // UF_COMPRESSED
)

var (
	castagnoli     = crc32.MakeTable(crc32.Castagnoli)
	decodedRecords = sync.Pool{New: func() any { return new([decodedRecord]byte) }}
)

// KeepDecoded has the parts that are read of a remote image's large compressed files, which above all
// are those of the dyld shared cache, kept decoded in the cache directory too. What is read again, by
// this process or a later one, is then neither decrypted, authenticated nor decompressed again, which is
// about half the time a macOS run takes to start its daemons, and little of the image is kept in memory
// for it. It takes some hundreds of megabytes of disk for a release. It is to be called before a file is
// opened, and does nothing for a local image, an OTA or one with no cache directory.
func (m *Image) KeepDecoded() {
	if m.remote != nil && m.remote.disk != nil && !m.isOTA() {
		m.decoded = map[string]*decodedFile{}
		m.decodedDir = filepath.Join(m.remote.disk.dir, "decoded") // to be pruned with the image
	}
}

// decodedOf is the reader of a file, an inode of a disk image, from what is kept of it decoded where that
// is wanted.
func (m *Image) decodedOf(member string, inode uint64, size int64, r io.ReaderAt) io.ReaderAt {
	if m.decoded == nil || size < decodedMinSize {
		return r
	}
	m.decodedMu.Lock()
	defer m.decodedMu.Unlock()
	key := fmt.Sprintf("%s:%d", member, inode)
	d := m.decoded[key]
	if d == nil {
		d = &decodedFile{source: r, size: size, open: func() (*diskCache, error) {
			return openDiskCache(m.decodedDir, key, (size+decodedBlock-1)/decodedBlock*decodedRecord, false)
		}}
		m.decoded[key] = d
	}
	return d
}

// closeDecoded closes what is kept of each file.
func (m *Image) closeDecoded() (err error) {
	m.decodedMu.Lock()
	defer m.decodedMu.Unlock()
	for _, d := range m.decoded { // they stay, for a file opened later not to open its own again
		d.mu.Lock()
		d.open = nil
		if d.kept != nil {
			err = errors.Join(err, d.kept.close())
			d.kept = nil
		}
		d.mu.Unlock()
	}
	return err
}

// decodedFile reads a file of an image, keeping each block of it that is read. A block is kept with a
// CRC-32C of it and its place, as nothing else says of one read back that it is what was written; one that is not is decoded
// again.
type decodedFile struct {
	source io.ReaderAt
	size   int64

	mu   sync.Mutex
	open func() (*diskCache, error) // gives kept when the file is first read; nil once it did, or is not to
	kept *diskCache                 // nil if it is not kept; of records: a block, filled up with zeros at the end of the file, and its checksum
}

func (d *decodedFile) ReadAt(p []byte, off int64) (n int, err error) {
	if off < 0 {
		return 0, fmt.Errorf("negative offset")
	}
	buf := decodedRecords.Get().(*[decodedRecord]byte)
	defer decodedRecords.Put(buf)
	record := buf[:]
	for n < len(p) && off < d.size {
		index := off / decodedBlock
		size := min(decodedBlock, d.size-index*decodedBlock)
		if kept, sound := d.read(record, index); !sound {
			if err := readExactAt(d.source, record[:size], index*decodedBlock); err != nil {
				return n, err
			}
			clear(record[size:])
			d.keep(record, index, kept)
		}
		count := copy(p[n:], record[off%decodedBlock:size])
		n += count
		off += int64(count)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// checksum is what a record's block has after it.
func checksum(record []byte, index int64) uint32 {
	place := binary.LittleEndian.AppendUint64(nil, uint64(index))
	return crc32.Update(crc32.Checksum(record[:decodedBlock], castagnoli), castagnoli, place)
}

// read reads a record that was kept, and says whether there is one and whether it is sound.
func (d *decodedFile) read(record []byte, index int64) (kept, sound bool) {
	kept = d.readKept(record, index)
	return kept, kept && checksum(record, index) == binary.LittleEndian.Uint32(record[decodedBlock:])
}

func (d *decodedFile) readKept(record []byte, index int64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.open != nil {
		d.kept, _ = d.open() // without a place to keep it the file is read as it is in the image
		d.open = nil
	}
	if d.kept == nil {
		return false
	}
	for n := 0; n < len(record); { // in parts, if another process kept one of its neighbors
		got, _ := d.kept.read(record[n:], index*decodedRecord+int64(n))
		if got == 0 {
			return false
		}
		n += got
	}
	return true
}

// keep keeps a record, its checksum filled in, if it can: a full disk is no reason to stop. again says that
// one is there, which is damaged.
func (d *decodedFile) keep(record []byte, index int64, again bool) {
	binary.LittleEndian.PutUint32(record[decodedBlock:], checksum(record, index))
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.kept != nil {
		_ = d.kept.store(index*decodedRecord, record, again)
	}
}
