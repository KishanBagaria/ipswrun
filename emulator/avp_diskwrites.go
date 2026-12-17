package emulator

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// What the guests write to the restore image's system disk (--restore-disk), which a Mac's
// drivers write as they would their own disk (a Data volume's keybag gets a user's unlock
// record), is kept apart from the image, which is never written: a block once written is read
// from then on as it was written. With a data volume it is kept in a file beside it, for the
// machine's next run, as its identity and its auxiliary storage are; without one, in memory.
//
// The file is a header (diskWritesMagic and the disk's size), a bitmap of the blocks written
// from diskWritesHeader on, one bit each, and the blocks themselves after it, each at its own
// place, so the file is sparse.

const (
	diskWritesFile   = "disk-writes"
	diskWritesBlock  = 4096
	diskWritesHeader = 4096
	diskWritesMagic  = "ipswrun disk writes\n"
)

type diskWrites struct {
	size    uint64            // the disk's
	written []byte            // a bit for each block, set once it is written
	file    *os.File          // nil: in memory
	head    int64             // where block 0 is in the file
	mem     map[uint64][]byte // the blocks written, without a file
}

func diskWritesLayout(size uint64) (bitmap, head int64) {
	bitmap = int64((size/diskWritesBlock + 1 + 7) / 8)
	bitmap = (bitmap + diskWritesHeader - 1) / diskWritesHeader * diskWritesHeader
	return bitmap, diskWritesHeader + bitmap
}

// openDiskWrites is the writes of a disk of size bytes kept in dir, or in memory where dir is "",
// made anew from base's (a --data-base directory) where base has them.
func openDiskWrites(dir, base string, size uint64) (*diskWrites, error) {
	bitmap, head := diskWritesLayout(size)
	w := &diskWrites{size: size, written: make([]byte, bitmap), head: head}
	if dir == "" {
		w.mem = map[uint64][]byte{}
		if err := w.takeBase(base); err != nil {
			return nil, fmt.Errorf("the disk's writes: %w", err)
		}
		return w, nil
	}
	path := filepath.Join(dir, diskWritesFile)
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if os.IsNotExist(err) {
		f, err = w.create(path, base)
	} else if err == nil {
		err = w.load(f)
	}
	if err != nil {
		if f != nil {
			f.Close()
		}
		return nil, fmt.Errorf("the disk's writes, %s: %w", path, err)
	}
	w.file = f
	return w, nil
}

// load reads an existing file's header and bitmap.
func (w *diskWrites) load(f *os.File) error {
	header := make([]byte, len(diskWritesMagic)+8)
	if _, err := f.ReadAt(header, 0); err != nil {
		return err
	}
	if !bytes.Equal(header[:len(diskWritesMagic)], []byte(diskWritesMagic)) {
		return fmt.Errorf("not a disk's writes")
	}
	if size := binary.LittleEndian.Uint64(header[len(diskWritesMagic):]); size != w.size {
		return fmt.Errorf("written to a disk of %d bytes, and this one has %d", size, w.size)
	}
	_, err := f.ReadAt(w.written, diskWritesHeader)
	return err
}

// create makes the file, with base's blocks where there is a base with writes of its own.
func (w *diskWrites) create(path, base string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	header := append([]byte(diskWritesMagic), make([]byte, 8)...)
	binary.LittleEndian.PutUint64(header[len(diskWritesMagic):], w.size)
	if err = f.Truncate(w.head + int64(w.size)); err == nil {
		_, err = f.WriteAt(header, 0)
	}
	if err == nil {
		w.file = f
		err = w.takeBase(base)
		w.file = nil
	}
	if err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	return f, nil
}

// takeBase writes the blocks base's writes have, where base (a --data-base directory) has any.
func (w *diskWrites) takeBase(base string) error {
	if base == "" {
		return nil
	}
	f, err := os.Open(filepath.Join(base, diskWritesFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("the base's: %w", err)
	}
	defer f.Close()
	from := &diskWrites{size: w.size, written: make([]byte, len(w.written)), head: w.head, file: f}
	if err := from.load(f); err != nil {
		return fmt.Errorf("the base's: %w", err)
	}
	block := make([]byte, diskWritesBlock)
	for b := uint64(0); b*diskWritesBlock < w.size; b++ {
		if !from.has(b) {
			continue
		}
		n := w.blockLen(b)
		if err := from.get(b, block[:n]); err != nil {
			return err
		}
		if err := w.put(b, block[:n]); err != nil {
			return err
		}
	}
	return nil
}

func (w *diskWrites) has(b uint64) bool { return w.written[b/8]&(1<<(b%8)) != 0 }

// blockLen is how long block b is: a whole block but at the disk's end.
func (w *diskWrites) blockLen(b uint64) int {
	return int(min(diskWritesBlock, w.size-b*diskWritesBlock))
}

// get reads block b, which was written, into p.
func (w *diskWrites) get(b uint64, p []byte) error {
	if w.file == nil {
		copy(p, w.mem[b])
		return nil
	}
	_, err := w.file.ReadAt(p, w.head+int64(b*diskWritesBlock))
	return err
}

// put writes block b, and then marks it written.
func (w *diskWrites) put(b uint64, p []byte) error {
	if w.file == nil {
		w.mem[b] = bytes.Clone(p)
		w.written[b/8] |= 1 << (b % 8)
		return nil
	}
	if _, err := w.file.WriteAt(p, w.head+int64(b*diskWritesBlock)); err != nil {
		return err
	}
	w.written[b/8] |= 1 << (b % 8)
	_, err := w.file.WriteAt(w.written[b/8:b/8+1], diskWritesHeader+int64(b/8))
	return err
}

// over puts the blocks written over p, which is the disk's from at as the image has it.
func (w *diskWrites) over(p []byte, at uint64) error {
	if len(p) == 0 {
		return nil // in no block
	}
	end := at + uint64(len(p))
	for b := at / diskWritesBlock; b*diskWritesBlock < end; b++ {
		if !w.has(b) {
			continue
		}
		block := make([]byte, w.blockLen(b))
		if err := w.get(b, block); err != nil {
			return err
		}
		start := b * diskWritesBlock
		lo, hi := max(start, at), min(start+uint64(len(block)), end)
		copy(p[lo-at:hi-at], block[lo-start:hi-start])
	}
	return nil
}

// write writes p to the disk at at, a block that is written in part first read as the disk has
// it (read).
func (w *diskWrites) write(p []byte, at uint64, read func([]byte, uint64) error) error {
	if len(p) == 0 {
		return nil // in no block
	}
	end := at + uint64(len(p))
	for b := at / diskWritesBlock; b*diskWritesBlock < end; b++ {
		start := b * diskWritesBlock
		block := make([]byte, w.blockLen(b))
		lo, hi := max(start, at), min(start+uint64(len(block)), end)
		if hi-lo < uint64(len(block)) {
			if err := read(block, start); err != nil {
				return err
			}
		}
		copy(block[lo-start:hi-start], p[lo-at:hi-at])
		if err := w.put(b, block); err != nil {
			return err
		}
	}
	return nil
}

func (w *diskWrites) close() {
	if w != nil && w.file != nil {
		w.file.Close()
		w.file = nil
	}
}
