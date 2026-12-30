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
// The first private file write is tracked independently of its bytes.
// An untouched prefetched page can still be ambiguous. File cache
// residency outside the guest, untracked objects and fork shadows stop.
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

func (p *Process) mincorePage(at uint64, a []uint64) byte { return p.pageQuery(at, "mincore", a) }

// pageQuery is what the kernel knows of the page at an address, as mincore says it; call names
// what asks, should it not be known.
func (p *Process) pageQuery(at uint64, call string, a []uint64) byte {
	stops := func(why string) byte {
		p.unimplemented(fmt.Sprintf("%s of the page at %#x, %s", call, at, why), a)
		return 0
	}
	r := p.findRegion(at)
	if r == nil || r.kind == reservedRegion {
		return mincoreAnonymous
	}
	// vm_map_page_range_info_internal consults the underlying object.
	// The same page can be resident or dirty through another mapping.
	if r.kind == sharedRegion && r.shared.references != nil {
		page := (r.off + at - r.start) / pageSize
		referenced, resident := r.shared.references[page]
		mf := p.m.mappedOwner(r.shared)
		if mf == nil {
			if !resident {
				return mincoreAnonymous
			}
			return mincoreAnonymous | mincoreIn | mincoreLookedAt | mincoreWritten
		}
		if page >= mf.valid()/pageSize {
			return 0
		}
		dirty, cached := p.m.uplPages[mf.id][page]
		if !resident && !cached {
			if mf.evicted[page] {
				return 0
			}
			return stops("whose external file cache residency is unknown")
		}
		bits := byte(mincoreIn)
		if referenced {
			bits |= mincoreLookedAt
		}
		if dirty || mf.unsynced[int(page)] {
			bits |= mincoreWritten
		}
		return bits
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
	if r.purgeable || anonymousAt(r, at) {
		if p.mapped[at/pageSize] == reusablePage {
			return stops("whose reference and dirty bits since MADV_FREE_REUSABLE are unknown")
		}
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
	switch p.mapped[at/pageSize] {
	case copiedFilePage:
		return copy
	case privateFilePage:
		if beside {
			return stops(besideWhy)
		}
		return read
	default:
		return stops("without file residency history")
	}
}

var zeroPage [pageSize]byte

// anonymousAt says whether the page at addr is memory of no file: anonymous memory, or a
// program's own data past what its file has.
func anonymousAt(r *region, addr uint64) bool {
	return r.kind == zeroRegion || r.kind == fileRegion && r.file == nil && r.off+(addr&^(pageSize-1)-r.start) >= uint64(len(r.data))
}

// mincorePageWise is a process asking mincore for the first time. Memory of no file comes in a
// page at a time (see faultPage), so a page of it that is here is one that was touched; what came
// in beside a touched page before that was so, in a snapshot of an older run, is let go if it
// holds only zeros (see letGoBeside).
func (p *Process) mincorePageWise() {
	if p.pageWise {
		return
	}
	p.pageWise = true
	gone := false
	for page := range p.along {
		at := page * pageSize
		if r := p.findRegion(at); r == nil || !p.isMapped(at) {
			delete(p.along, page)
		} else if anonymousAt(r, at) {
			gone = p.letGoBeside(page) || gone
		}
	}
	if gone {
		p.uc.forgetTranslations()
	}
}

// letGoBeside lets the page of memory of no file go if it came in beside a page touched and holds
// only zeros, to come back when it is touched: until then it is not known to have been (it stays
// beside). One that holds anything else was written, so touched. It reports whether the page
// went; the caller forgets the translations.
func (p *Process) letGoBeside(page uint64) bool {
	at := page * pageSize
	if _, beside := p.along[page]; !beside || !p.isMapped(at) {
		return false
	}
	held, err := p.uc.memRead(at, pageSize)
	if err != nil {
		stopf("reading the page at %#x: %v", at, err)
	}
	if !bytes.Equal(held, zeroPage[:]) {
		delete(p.along, page)
		return false
	}
	p.uc.memUnmap(at, pageSize)
	p.removePage(page)
	return true
}
