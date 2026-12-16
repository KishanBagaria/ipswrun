// Package apfsdisk adds empty volumes to an APFS container that is otherwise read as it is: the
// blocks it changes or allocates are kept in memory over the original, which is never written.
package apfsdisk

import (
	"io"
	"sort"
	"sync"
)

const blockSize = 4096

// Disk is a container's original with some of its blocks replaced in memory.
type Disk struct {
	base   io.ReaderAt
	size   int64
	mu     sync.Mutex
	blocks map[uint64][]byte // by block number, each blockSize bytes
}

// Size is the original's size: the container is no larger for the volumes added.
func (d *Disk) Size() int64 { return d.size }

// Changed is the numbers of the blocks that differ from the original, in order.
func (d *Disk) Changed() []uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := make([]uint64, 0, len(d.blocks))
	for b := range d.blocks {
		n = append(n, b)
	}
	sort.Slice(n, func(i, j int) bool { return n[i] < n[j] })
	return n
}

// ReadAt reads the original, with the blocks this disk has in their place.
func (d *Disk) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, io.ErrUnexpectedEOF
	}
	if off >= d.size {
		return 0, io.EOF
	}
	want := len(p)
	if int64(want) > d.size-off {
		p = p[:d.size-off]
	}
	n, err := d.base.ReadAt(p, off)
	if n == len(p) {
		err = nil
	} else if err == nil {
		err = io.ErrUnexpectedEOF
	}
	d.mu.Lock()
	for b, data := range d.blocks {
		start := int64(b) * blockSize
		if start >= off+int64(len(p)) || start+blockSize <= off {
			continue
		}
		lo, hi := max(start, off), min(start+blockSize, off+int64(len(p)))
		copy(p[lo-off:hi-off], data[lo-start:hi-start])
	}
	d.mu.Unlock()
	if err == nil && len(p) < want {
		err = io.EOF
	}
	return n, err
}

// block is block b as this disk has it, a copy the caller may change.
func (d *Disk) block(b uint64) ([]byte, error) {
	p := make([]byte, blockSize)
	if int64(b) >= d.size/blockSize {
		return nil, io.ErrUnexpectedEOF
	}
	if _, err := d.ReadAt(p, int64(b)*blockSize); err != nil {
		return nil, err
	}
	return p, nil
}

// put replaces block b with data.
func (d *Disk) put(b uint64, data []byte) {
	d.mu.Lock()
	d.blocks[b] = data
	d.mu.Unlock()
}
