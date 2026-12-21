package emulator

// What a page query says of a page (mach/vm_statistics.h VM_PAGE_QUERY_PAGE_*).
const (
	pageQueryPresent     = 0x1
	pageQueryRef         = 0x4
	pageQueryDirty       = 0x8
	pageQueryCopied      = 0x20
	pageQueryExternal    = 0x80
	pageQueryCSValidated = 0x100
)

// migVMPageRangeQuery is mach_vm_page_range_query (4820) of the caller's own task: {address,
// size, where to put them, how many}: what the kernel knows of each page from the page the
// address is in up to the end of the range, an int for each, no more of them than asked for, and
// how many it put (osfmk/vm/vm_user.c). As measured on macOS 27.3 (a probe of each case):
//
//   - no size, or none asked for, is no error, and none are put;
//   - a count or a range that runs past the end of all addresses is KERN_INVALID_ARGUMENT, and
//     a place it cannot put them is copyout's EFAULT (14) as the routine's own code, with those
//     of the first gigabytes it could put put;
//   - each is what mincore says of the page in the bits the kernel has for it (kern_mman.c makes
//     mincore's of them): there, read or looked at (both of memory of no file once it is touched),
//     written, its own copy of a file's page, a page of a file. Memory there is none of is 0;
//   - a page of a file's, mapped to be run, that is there has been checked against the file's
//     signature: the program's own code and the shared cache's, as measured; its data, a file of
//     no code, read, has not.
//
// What mincore does not know of a page, this does not either, and stops in the same way.
func migVMPageRangeQuery(p *Process, body []byte) migReply {
	if len(body) < 64 {
		return migCode(migBadArguments)
	}
	addr, size, into, count := le.Uint64(body[32:]), le.Uint64(body[40:]), le.Uint64(body[48:]), le.Uint64(body[56:])
	if count > ^uint64(0)/4 || into+4*count < into || addr+size < addr || align(addr+size, pageSize) < addr {
		return migCode(kernInvalidArg)
	}
	if count == 0 || size == 0 {
		return migData(le64(count))
	}
	start, end := addr&^(pageSize-1), align(addr+size, pageSize)
	pages := min((end-start)/pageSize, count)
	p.mincorePageWise()
	// vm_user.c puts them a gigabyte of pages at a time; what one chunk could not put is the end.
	const chunk = (1 << 30) / pageSize
	put := uint64(0)
	for put < pages {
		n := min(pages-put, chunk)
		out := make([]byte, 0, 4*n)
		for i := uint64(0); i < n; i++ {
			out = append(out, le32(p.pageDisposition(start+(put+i)*pageSize))...)
		}
		if p.writeSome(into+4*put, out) {
			return migCode(eFAULT)
		}
		put += n
	}
	return migData(le64(put))
}

// pageDisposition is what a page query says of the page at an address.
func (p *Process) pageDisposition(at uint64) uint32 {
	bits := p.pageQuery(at, "mach_vm_page_range_query", nil)
	var d uint32
	if bits&mincoreIn != 0 {
		d |= pageQueryPresent
	}
	if bits&mincoreLookedAt != 0 {
		d |= pageQueryRef
	}
	// limit(diverge): memory of no file that was only read is said to be written too, as mincore says it; macOS 27.3 said so of it at times (0xd) and mostly not (0x5).
	if bits&mincoreWritten != 0 {
		d |= pageQueryDirty
	}
	if bits&mincoreCopied != 0 {
		d |= pageQueryCopied
	}
	if bits&mincoreAnonymous == 0 {
		d |= pageQueryExternal
	}
	// limit(unmeasured): a page of a file's checked against its signature through another mapping, to be run, of this process's or another's, is said not to be of a mapping that is not to be run.
	// limit(diverge): which files have a signature is not kept, so a page of a file of none, mapped to be run, is said to have been checked too; macOS 27.3 refuses such a mapping (mmap of PROT_READ|PROT_EXEC, private or shared, is EPERM, measured), and here mmap takes it.
	if r := p.findRegion(at); d&(pageQueryPresent|pageQueryExternal) == pageQueryPresent|pageQueryExternal && r != nil && r.prot()&4 != 0 { // VM_PROT_EXECUTE
		d |= pageQueryCSValidated
	}
	return d
}
