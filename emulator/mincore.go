package emulator

import (
	"bytes"
	"fmt"
)

// What mincore says of a page (sys/mman.h): that it is in memory, has been looked at, has been
// written, is a copy made when it was written, and is memory of no file.
const (
	mincoreIn        = 0x01
	mincoreLookedAt  = 0x02
	mincoreWritten   = 0x04
	mincoreCopied    = 0x40
	mincoreAnonymous = 0x80
)

// sysMincore is mincore(address, length, a byte for each page): what the kernel knows of each
// page the bytes asked of touch, which is what a page query says of it (bsd/kern/kern_mman.c).
// As measured on macOS 27.2.1 (tests/kernel/memory/mincore.c):
//
//   - no length is asked nothing, and the bytes are left; an address and length that pass the
//     end of all addresses are EINVAL; bytes that cannot be written are EFAULT;
//   - a page of no memory at all, as one unmapped, address 0 or one with a tag in its top
//     byte, is 0x80 and no error;
//   - a page of memory of no file, as a program's own zeroed data past what its file has, is
//     0x80 until it is read or written and 0x87 after, though only a zero was written and
//     though it may be touched no more (mprotect);
//   - a page of a file's, of the program's own or of the shared cache's that the process has
//     read or run is 0x03, and one it has written is its own copy, 0xc7, though it wrote what
//     was there.
//
// Memory comes in blockSize at a time, and of what comes in only the page touched, by the
// process or the kernel for it, is known to have been: one that came in beside it stops. What was written is known by what the page holds, so a page
// that holds what its file does is one read or run only where it may never be written (code,
// constants), and stops where it may: it may have been written as it was. Of a file's page
// that this process did not touch a Mac says what its other processes have read (0x03 of the
// shared cache in use, 0 of a file not read, as measured): that stops, and so does what was
// not measured to be told from here: memory a copy of the process has or is a copy of, where
// a page written since the copy is 0xc7 while both live and 0x87 otherwise; memory that is
// shared between tasks. Purgeable mappings fault one page at a time (purgestate.c).
func sysMincore(p *Process, a []uint64) int64 {
	addr, length, vec := a[0], a[1], a[2] // as it is: a tagged address is of no memory
	if addr+length < addr || align(addr+length, pageSize) < addr {
		return -eINVAL
	}
	start, end := addr&^(pageSize-1), align(addr+length, pageSize)
	if length == 0 {
		return 0
	}
	// kern_mman.c copies one MAX_PAGE_RANGE_QUERY chunk at a time.
	// Earlier chunks remain visible if a later copyout faults.
	const chunkPages = (1 << 30) / pageSize
	p.mincorePageWise()
	out := make([]byte, min((end-start)/pageSize, chunkPages))
	for start < end {
		n := min((end-start)/pageSize, chunkPages)
		for i := range out[:n] {
			out[i] = p.mincorePage(start, a)
			start += pageSize
		}
		p.write(vec, out[:n])
		vec += n
	}
	return 0
}

func (p *Process) mincorePage(at uint64, a []uint64) byte {
	stops := func(why string) byte {
		p.unimplemented(fmt.Sprintf("mincore of the page at %#x, %s", at, why), a)
		return 0
	}
	r := p.findRegion(at)
	if r == nil {
		return mincoreAnonymous
	}
	switch {
	case r.forked || r.copied:
		return stops("which a copy of the process has too: what was written since the copy is not known")
	case r.kind == sharedRegion && !r.purgeable:
		return stops("which is shared")
	}
	const touched, copy, read = mincoreAnonymous | mincoreWritten | mincoreLookedAt | mincoreIn, mincoreAnonymous | mincoreCopied | mincoreWritten | mincoreLookedAt | mincoreIn, mincoreLookedAt | mincoreIn
	_, beside := p.along[at/pageSize]
	const besideWhy = "which came in with a page beside it that was touched: whether it was too is not known"
	o := r.off + (at - r.start)
	if r.purgeable || anonymousAt(r, at) {
		if beside {
			return stops(besideWhy)
		}
		if p.isMapped(at) {
			return touched
		}
		return mincoreAnonymous
	}
	if !p.isMapped(at) {
		return stops("of a file's that this process has not touched: a Mac says what its other processes have read")
	}
	held, err := p.uc.memRead(at, pageSize)
	if err != nil {
		stopf("mincore: reading the page at %#x: %v", at, err)
	}
	var was []byte
	switch {
	case r.kind == cacheRegion:
		was = p.cachePages(at, pageSize)
	case r.file != nil:
		data, err := away(p.m.clock, func() ([]byte, error) { return r.file.Pread(int64(o), pageSize) })
		if err != nil {
			stopf("mincore: reading %s: %v", r.name, err)
		}
		if was = data; len(was) == 0 {
			return stops("past what its file has")
		}
	default:
		was = r.data[o:min(o+pageSize, uint64(len(r.data)))]
	}
	if n := len(was); !bytes.Equal(held[:n], was) || !bytes.Equal(held[n:], zeroPage[n:]) {
		return copy // written by the process, so touched, whether or not it came in beside another
	}
	if beside {
		return stops(besideWhy)
	}
	if r.maxProt()&protWrite == 0 {
		return read
	}
	return stops("of a file's as the file has it, which may be written: whether it was written as it was is not known")
}

var zeroPage [pageSize]byte

// anonymousAt says whether the page at addr is memory of no file: anonymous memory, or a
// program's own data past what its file has.
func anonymousAt(r *region, addr uint64) bool {
	return r.kind == zeroRegion || r.kind == fileRegion && r.file == nil && r.off+(addr&^(pageSize-1)-r.start) >= uint64(len(r.data))
}

// mincorePageWise is a process asking mincore for the first time: from then on its memory of no
// file comes in a page at a time, so a page of it that is here is one that was touched. Of what
// came in beside a page touched before, a page that holds anything but zeros was written; one
// of zeros is let go, to come back when it is touched, and until then is not known to have been.
func (p *Process) mincorePageWise() {
	if p.pageWise {
		return
	}
	p.pageWise = true
	gone := false
	for page := range p.along {
		at := page * pageSize
		r := p.findRegion(at)
		if r == nil || !p.isMapped(at) {
			delete(p.along, page)
			continue
		}
		if !anonymousAt(r, at) {
			continue
		}
		held, err := p.uc.memRead(at, pageSize)
		if err != nil {
			stopf("mincore: reading the page at %#x: %v", at, err)
		}
		if !bytes.Equal(held, zeroPage[:]) {
			delete(p.along, page)
			continue
		}
		p.uc.memUnmap(at, pageSize)
		delete(p.mapped, page)
		gone = true
	}
	if gone {
		p.uc.forgetTranslations()
	}
}
