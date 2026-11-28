package emulator

import "slices"

// mach_vm_reallocate (request 4829 of a task's memory, which libmalloc on macOS 27 grows a large
// block by) is in no source: what it does was measured on a Mac of macOS 27.2.1, by the
// library's own stub for it, with memory of no file (tests/kernel/memory/reallocate.c).
//
//	(task, address, size, in and out: new address, new size, mask, keep, flags)
//
// The memory at address, of size, becomes memory of the new size, which is no smaller: where it
// is if there is room after it, and elsewhere if not, at a place the mask lets it be. What was
// in it is in it, and the rest is nothing; each page keeps what it may be used for and how a
// copy of the process has it. Where it moved, the old place is no longer memory, unless keep is
// 1, when it stays, emptied. The flags have to say it may be anywhere, and may name what it is
// for; nothing else. What it is given as the new address did not change what it did. A Mac was
// seen to leave memory where it is and to move it when there was room after it; here it stays
// if there is, unless the old place is to be kept.
func migVMReallocate(p *Process, body []byte) migReply {
	addr, size, newSize, mask := le.Uint64(body[32:]), le.Uint64(body[40:]), le.Uint64(body[56:]), le.Uint64(body[64:])
	keep, flags := le.Uint32(body[72:]), le.Uint32(body[76:])
	const anywhere, what = 1, 0xFF000000 // VM_FLAGS_ANYWHERE, and the tag
	switch {
	case flags&^(anywhere|what) != 0, keep > 1, size == 0, newSize < size, (addr|size|newSize)%pageSize != 0, addr+size < addr:
		return migCode(kernInvalidArg) // the last of them a size that goes past the end of all addresses
	}
	for at := addr; at < addr+size; at += pageSize {
		if p.findRegion(at) == nil {
			return migCode(kernInvalidAddress)
		}
	}
	if flags&anywhere == 0 { // with room after it too, as measured
		return migCode(kernNoSpace)
	}
	if newSize == size {
		return migData(le64(addr))
	}
	p.split(addr)
	p.split(addr + size)
	old := p.overlaps(addr, addr+size)
	if slices.ContainsFunc(old, func(r *region) bool { return r.kind != zeroRegion || r.purgeable || r.readOnly }) || p.ring != nil && p.ring.addr < addr+size && addr < p.ring.addr+p.ring.size {
		p.unimplemented("mach_vm_reallocate of memory that is a file's, shared, or kept by the kernel for the process", []uint64{addr, size, newSize})
		return migCode(kernInvalidArg)
	}
	// The rest is used and inherited as the first of what it grows from, as measured of memory
	// of which half might be written and half only read, either way round.
	first := *old[0]
	rest := func(from, to uint64) {
		for _, n := range p.overlaps(from, to) {
			n.inherits = first.inherits
		}
		p.protect(from, to, first.prot())
	}
	grown := allocation{name: "vm_reallocate", deny: denied(vmProtDefault)}
	if addr&mask == 0 && keep == 0 {
		if _, ok := p.vmMap(addr+size, newSize-size, 0, 0, grown); ok { // there is room after it
			rest(addr+size, addr+newSize)
			p.note("  mach_vm_reallocate(%#x, %#x -> %#x) where it is", addr, size, newSize)
			return migData(le64(addr))
		}
	}
	start, ok := p.vmMap(0, newSize, mask, anywhere, grown)
	if !ok {
		return migCode(kernNoSpace)
	}
	rest(start+size, start+newSize)
	// What has been touched goes over, page by page; the rest is nothing there as it was here.
	for at := addr; at < addr+size; at += pageSize {
		if p.isMapped(at) {
			p.write(start+(at-addr), p.read(at, pageSize))
		}
	}
	for _, r := range old {
		from, to := start+(r.start-addr), start+(r.end-addr)
		p.split(from)
		p.split(to)
		for _, n := range p.overlaps(from, to) {
			n.inherits, n.behavior, n.touched = r.inherits, r.behavior, r.touched
		}
		p.protect(from, to, r.prot())
	}
	kept := make([]region, len(old)) // what each part of the old place was, for the place if it stays
	for i, r := range old {
		kept[i] = *r
	}
	if keep == 0 {
		p.unmap(addr, addr+size)
	} else { // it stays, with nothing in it
		p.unmap(addr, addr+size)
		if _, ok := p.vmMap(addr, size, 0, 0, allocation{name: "vm_reallocate", deny: denied(vmProtDefault)}); !ok {
			p.unimplemented("mach_vm_reallocate that keeps the old place, which could not be had again", []uint64{addr, size})
		}
		for _, r := range kept { // used and inherited as it was, as measured
			p.split(r.start)
			p.split(r.end)
			for _, n := range p.overlaps(r.start, r.end) {
				n.inherits = r.inherits
			}
			p.protect(r.start, r.end, r.prot())
		}
	}
	p.note("  mach_vm_reallocate(%#x, %#x -> %#x) = %#x", addr, size, newSize, start)
	return migData(le64(start))
}

// migVMInherit is mach_vm_inherit (4803): minherit by its Mach name. From the source and not
// measured: what it refuses is said as an argument that is none.
func migVMInherit(p *Process, body []byte) migReply {
	if sysMinherit(p, []uint64{le.Uint64(body[32:]), le.Uint64(body[40:]), uint64(le.Uint32(body[48:]))}) != 0 {
		return migCode(kernInvalidArg)
	}
	return migCode(0)
}
