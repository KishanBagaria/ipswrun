package emulator

import "slices"

// migVMRegion is mach_vm_region (4816): the region an address is in, or the next one after it
// (KERN_INVALID_ADDRESS where there is none), and of it what it may do and at most, how a copy
// of the process has it, how far into what it maps it starts, and how it was said it would be
// read. Of its kinds only the basic one in 64 bits (9) is answered; one there is not, and room
// for fewer than its nine words, are KERN_INVALID_ARGUMENT. As measured on macOS 27.2.1
// (tests/kernel/memory/vmregion.c):
//
//   - at most everything, but what was opened to read only and mapped to be shared: to read
//     and to run;
//   - a copy of the process gets its own (1), and shares what was mapped to be shared (0);
//   - a file's region starts where in the file it was mapped; memory of no file starts as far
//     into its mapping as it lies, until it is first touched, and from then where the region
//     touched began;
//   - the name of what it maps is no port, and it is never said to be shared or wired.
//
// A Mac's kernel makes one region of neighbours that are alike, and here each mapping is its
// own: a program that maps side by side finds more regions here.
func migVMRegion(p *Process, body []byte) migReply {
	// The address as it is given: one with a mark in its top byte is past all memory, as
	// measured (tests/kernel/memory/reallocate.c), where a program's own use of it is not.
	addr, flavor, count := le.Uint64(body[32:]), le.Uint32(body[40:]), le.Uint32(body[44:])
	switch {
	case flavor == 11 || flavor == 12 || flavor == 13: // the other kinds there are, which were not measured
		return migReply{none: true}
	case flavor == 10: // the older kind is answered as the newer, in xnu's source and as measured
	case flavor != 9:
		return migCode(kernInvalidArg)
	}
	if count < 9 {
		return migCode(kernInvalidArg)
	}
	at, info := p.regionBasicInfo(addr)
	if at == nil {
		return migCode(kernInvalidAddress)
	}
	return migReply{
		body:    slices.Concat(le32(1), portDescriptor(0, moveSend), ndr, le64(at.start, at.end-at.start), le32(9), info),
		complex: true,
	}
}

// regionBasicInfo is the region of a process an address is in, or the next one after it (nil
// where there is none), and what mach_vm_region says of it in its basic kind of 64 bits: nine
// words (see migVMRegion).
func (p *Process) regionBasicInfo(addr uint64) (*region, []byte) {
	var at *region
	for _, r := range p.regions {
		if r.end > addr && (at == nil || r.start < at.start) {
			at = r
		}
	}
	if at == nil {
		return nil, nil
	}
	most, inherit := at.maxProt(), at.inheritance()
	shared := uint32(0)
	if at.copied {
		shared = 1
	}
	into := at.into
	if at.shared != nil {
		into = at.off
	}
	return at, slices.Concat(le32(at.prot(), most, inherit, shared, 0), le64(into), le32(at.behavior, 0))[:36]
}

// migVMRegionRecurse is mach_vm_region_recurse (4815): returns vm_region_submap_short_info_64
// (12 words) or vm_region_submap_info_64 (v0=16, v1=17, v2=19, v3=21 words) for the region at
// or after address, as measured on macOS 27.2.1.
func migVMRegionRecurse(p *Process, body []byte) migReply {
	if len(body) < 48 {
		return migCode(kernInvalidArg)
	}
	addr, depth, reqCnt := le.Uint64(body[32:]), le.Uint32(body[40:]), le.Uint32(body[44:])
	const (
		shortWords = 12
		v0Words    = 16
		v1Words    = 17
		v2Words    = 19
		v3Words    = 21
	)
	var outWords uint32
	switch {
	case reqCnt < shortWords:
		return migCode(kernInvalidArg)
	case reqCnt < v0Words:
		outWords = shortWords
	case reqCnt < v1Words:
		outWords = v0Words
	case reqCnt < v2Words:
		outWords = v1Words
	case reqCnt < v3Words:
		outWords = v2Words
	default:
		outWords = v3Words
	}
	var at *region
	for _, r := range p.regions {
		if r.end > addr && (at == nil || r.start < at.start) {
			at = r
		}
	}
	if at == nil {
		return migCode(kernInvalidAddress)
	}
	most, inherit := at.maxProt(), at.inheritance()
	into := at.into
	if at.shared != nil {
		into = at.off
	}
	var resident uint32
	for a := at.start; a < at.end; a += pageSize {
		if p.isMapped(a) {
			resident++
		}
	}
	refCount := uint32(1)
	if at.shared != nil && at.shared.refs > 0 {
		refCount = uint32(at.shared.refs)
	}
	var extPager, shareMode byte
	if at.kind == fileRegion || at.kind == cacheRegion || (at.shared != nil && p.m.mappedOwner(at.shared) != nil) {
		extPager = 1
	}
	// SM_COW, SM_PRIVATE, SM_EMPTY, SM_SHARED and SM_TRUESHARED of vm_region.h. Memory of no
	// file is as measured (macOS 27.2): what was never touched is empty, unless it was made to
	// be let be emptied (VM_FLAGS_PURGABLE), which has its pages' object from the start; what
	// only this process has is private, shared with its copies or not; what a copy of the
	// process was made of is copy-on-write from then on, the copy gone or not, but for what may
	// be emptied; and what processes share is shared while more than one has it.
	// limit(unmeasured): the share mode vm_region gives of a file's memory, the shared cache's and a named shared memory's was not compared with a Mac's
	const (
		smCOW        = 1
		smPrivate    = 2
		smEmpty      = 3
		smShared     = 4
		smTrueShared = 5
	)
	anonShared := at.shared != nil && at.name == "shared memory" && p.m.mappedOwner(at.shared) == nil
	var have int // the processes still running that have the memory
	if anonShared {
		for _, other := range p.m.procs {
			if !other.exited && slices.ContainsFunc(other.regions, func(r *region) bool { return r.shared == at.shared }) {
				have++
			}
		}
	}
	switch {
	case anonShared && have > 1:
		shareMode = smShared
	case anonShared && resident == 0 && !at.purgeable:
		shareMode = smEmpty
	case anonShared:
		shareMode = smPrivate
	case at.shared != nil && at.copied:
		shareMode = smTrueShared
	case at.shared != nil:
		shareMode = smPrivate
	case at.kind == zeroRegion && at.purgeable:
		shareMode = smPrivate
	case at.forked:
		shareMode = smCOW
	case resident == 0 && at.kind == zeroRegion:
		shareMode = smEmpty
	case at.kind == zeroRegion:
		shareMode = smPrivate
	default:
		shareMode = smShared
	}

	var info []byte
	if outWords == shortWords {
		// struct vm_region_submap_short_info_64 (48 bytes, #pragma pack(4))
		info = make([]byte, shortWords*4)
		le.PutUint32(info[0:], at.prot())
		le.PutUint32(info[4:], most)
		le.PutUint32(info[8:], inherit)
		le.PutUint64(info[12:], into)
		le.PutUint32(info[20:], uint32(at.tag)) // user_tag
		le.PutUint32(info[24:], refCount)
		le.PutUint16(info[28:], 0) // shadow_depth
		info[30] = extPager
		info[31] = shareMode
		le.PutUint32(info[32:], 0) // is_submap
		le.PutUint32(info[36:], at.behavior)
		le.PutUint32(info[40:], 0) // object_id
		le.PutUint16(info[44:], 0) // user_wired_count
		le.PutUint16(info[46:], 0) // flags
	} else {
		// struct vm_region_submap_info_64 (up to 84 bytes, #pragma pack(4))
		full := make([]byte, v3Words*4)
		le.PutUint32(full[0:], at.prot())
		le.PutUint32(full[4:], most)
		le.PutUint32(full[8:], inherit)
		le.PutUint64(full[12:], into)
		le.PutUint32(full[20:], uint32(at.tag)) // user_tag
		le.PutUint32(full[24:], resident)
		le.PutUint32(full[28:], 0) // pages_shared_now_private
		le.PutUint32(full[32:], 0) // pages_swapped_out
		le.PutUint32(full[36:], 0) // pages_dirtied
		le.PutUint32(full[40:], refCount)
		le.PutUint16(full[44:], 0) // shadow_depth
		full[46] = extPager
		full[47] = shareMode
		le.PutUint32(full[48:], 0) // is_submap
		le.PutUint32(full[52:], at.behavior)
		le.PutUint32(full[56:], 0) // object_id
		le.PutUint16(full[60:], 0) // user_wired_count
		le.PutUint16(full[62:], 0) // flags
		// v1 (64..68): pages_reusable = 0
		// v2 (68..76): object_id_full = 0
		// v3 (76..84): pages_wired, wire_tag, padding = 0
		info = full[:outWords*4]
	}
	return migData(slices.Concat(le64(at.start, at.end-at.start), le32(depth, outWords), info))
}
