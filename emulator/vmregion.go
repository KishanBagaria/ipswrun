package emulator

import "slices"

// migVMRegion is mach_vm_region (4816): the region an address is in, or the next one after it
// (KERN_INVALID_ADDRESS where there is none), and of it what it may do and at most, how a copy
// of the process has it, how far into what it maps it starts, and how it was said it would be
// read. For basic information (9), an unknown kind and room
// for fewer than its nine words, are KERN_INVALID_ARGUMENT. As measured on macOS 27.2.1
// (tests/kernel/memory/vmregion.c):
//
//   - at most everything, but what was opened to read only and mapped to be shared: to read
//     and to run;
//   - a copy of the process gets its own (1), and shares what was mapped to be shared (0);
//   - a file's region starts where in the file it was mapped; memory of no file starts as far
//     into its mapping as it lies, until it is first touched, and from then where the region
//     touched began;
//   - the name of what it maps is no port.
//
// A Mac's kernel makes one region of neighbours that are alike, and here each mapping is its
// own: a program that maps side by side finds more regions here.
func migVMRegion(p *Process, body []byte) migReply {
	if len(body) < 48 {
		return migCode(kernInvalidArg)
	}
	p.note("  mach_vm_region flavor %d", le.Uint32(body[40:]))
	// The address as it is given: one with a mark in its top byte is past all memory, as
	// measured (tests/kernel/memory/reallocate.c), where a program's own use of it is not.
	addr, flavor, count := le.Uint64(body[32:]), le.Uint32(body[40:]), le.Uint32(body[44:])
	switch {
	case flavor == 12: // VM_REGION_TOP_INFO
		if count < 5 {
			return migCode(kernInvalidArg)
		}
		at := p.regionFrom(addr)
		if at == nil {
			return migCode(kernInvalidAddress)
		}
		return regionReply(at, p.regionTopInfo(at))
	case flavor == 11 || flavor == 13: // the other kinds there are, which were not measured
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
	return regionReply(at, info)
}

func regionReply(at *region, info []byte) migReply {
	return migReply{
		body:    slices.Concat(le32(1), portDescriptor(0, moveSend), ndr, le64(at.start, at.end-at.start), le32(uint32(len(info)/4)), info),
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
	return at, slices.Concat(le32(at.prot(), most, inherit, shared, 0), le64(into), le32(at.behavior, uint32(at.userWires)))[:36]
}

// migVMRegionRecurse is mach_vm_region_recurse (4815): returns vm_region_submap_short_info_64
// (12 words) or vm_region_submap_info_64 (v0=16, v1=17, v2=19, v3=21 words) for the region at
// or after address, as measured on macOS 27.2.1.
func migVMRegionRecurse(p *Process, body []byte) migReply {
	if len(body) < 48 {
		return migCode(kernInvalidArg)
	}
	// The requested depth is a maximum. Our entries are all in the top map.
	addr, reqCnt := le.Uint64(body[32:]), le.Uint32(body[44:])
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
	var resident, reusable, dirty uint32
	named := at.shared != nil && at.shared.shmName != "" && at.shared.references != nil
	if named {
		first, end := at.off/pageSize, (at.off+at.end-at.start)/pageSize
		for page := range at.shared.references {
			if page >= first && page < end {
				resident++
			}
		}
		dirty = resident // even a first read faults a dirty zero-fill page
	} else if at.kind != reservedRegion {
		for a := at.start; a < at.end; a += pageSize {
			if p.isMapped(a) {
				resident++
				if p.mapped[a/pageSize] == reusablePage {
					reusable++
				}
			}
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
	// limit(unmeasured): vm_region share modes for file mappings and the shared cache have not been measured.
	const (
		smCOW        = 1
		smPrivate    = 2
		smEmpty      = 3
		smShared     = 4
		smTrueShared = 5
	)
	anonShared := !named && at.shared != nil && at.name == "shared memory" && p.m.mappedOwner(at.shared) == nil
	var have int // the processes still running that have the memory
	if anonShared {
		for _, other := range p.m.procs {
			if !other.exited && slices.ContainsFunc(other.regions, func(r *region) bool { return r.shared == at.shared }) {
				have++
			}
		}
	}
	switch {
	case at.kind == reservedRegion:
		shareMode, refCount = smEmpty, 0
	case named:
		refCount = p.m.shmReferences(at.shared)
		shareMode = smPrivate
		if refCount > 1 {
			shareMode = smTrueShared
		}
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
		le.PutUint32(info[40:], 0)            // object_id
		le.PutUint16(info[44:], at.userWires) // user_wired_count
		le.PutUint16(info[46:], 0)            // flags
	} else {
		// struct vm_region_submap_info_64 (up to 84 bytes, #pragma pack(4))
		full := make([]byte, v3Words*4)
		le.PutUint32(full[0:], at.prot())
		le.PutUint32(full[4:], most)
		le.PutUint32(full[8:], inherit)
		le.PutUint64(full[12:], into)
		le.PutUint32(full[20:], uint32(at.tag)) // user_tag
		le.PutUint32(full[24:], resident)
		le.PutUint32(full[28:], 0)     // pages_shared_now_private
		le.PutUint32(full[32:], 0)     // pages_swapped_out
		le.PutUint32(full[36:], dirty) // pages_dirtied
		le.PutUint32(full[40:], refCount)
		le.PutUint16(full[44:], 0) // shadow_depth
		full[46] = extPager
		full[47] = shareMode
		le.PutUint32(full[48:], 0) // is_submap
		le.PutUint32(full[52:], at.behavior)
		le.PutUint32(full[56:], 0)            // object_id
		le.PutUint16(full[60:], at.userWires) // user_wired_count
		le.PutUint16(full[62:], 0)            // flags
		le.PutUint32(full[64:], reusable)     // pages_reusable
		// v2 (68..76): object_id_full = 0
		// v3 counts wired pages of the backing object even across
		// protection and wire-count splits (wireledger.c).
		if outWords >= v3Words {
			var wired uint64
			for _, r := range p.regions {
				if r.userWires != 0 && (at == r || at.shared != nil && at.shared == r.shared || at.vmID != 0 && at.vmID == r.vmID) {
					wired += r.end - r.start
				}
			}
			if wired != 0 {
				le.PutUint32(full[76:], uint32(wired/pageSize))
				le.PutUint16(full[80:], 24) // VM_KERN_MEMORY_MLOCK
			}
		}
		info = full[:outWords*4]
	}
	return migData(slices.Concat(le64(at.start, at.end-at.start), le32(0, outWords), info))
}

// vmObject names a backing object within the guest. A split of a region
// keeps the object's name and aliases of shared memory use the same name.
func (m *Machine) vmObject(r *region) uint32 {
	id := &r.vmID
	if r.shared != nil {
		id = &r.shared.vmID
	}
	if *id == 0 {
		m.vmObjectID++
		*id = m.vmObjectID
	}
	return *id
}

// XNU keeps a memory entry for the POSIX object until both its name
// and last descriptor are gone. Every mapping adds a separate reference.
// VM_REGION_TOP_INFO calls this SM_SHARED, recurse calls it SM_TRUESHARED
// (shmstate.c).
func (m *Machine) shmReferences(s *sharedMemory) uint32 {
	refs := s.refs - s.shmOpens
	if s.shmOpens > 0 && m.named[s.shmName] != s {
		refs++
	}
	return uint32(refs)
}

// XNU vm_map_region_top_walk counts the whole object's resident pages,
// capped by the entry size, even when the entry is just a protection split.
// limit(unmeasured): VM_REGION_TOP_INFO counts guest mappings, without the host's external pager references or shadow chains. File and cache residency is local to guest mappings.
func (p *Process) regionTopInfo(at *region) []byte {
	p.mincorePageWise()
	const cow, private, empty, shared = 1, 2, 3, 4
	if at.kind == reservedRegion || at.kind == zeroRegion && !at.touched && !at.purgeable {
		return le32(0, 0, 0, 0, empty)
	}
	id := p.m.vmObject(at)
	if s := at.shared; s != nil && s.shmName != "" && s.references != nil {
		refs := p.m.shmReferences(s)
		pages := uint32(min(uint64(len(s.references)), (at.end-at.start)/pageSize))
		if refs > 1 {
			return le32(id, refs, 0, pages, shared)
		}
		return le32(id, refs, pages, 0, private)
	}
	var refs, pages uint32
	var offsets map[uint64]bool
	if at.shared != nil {
		offsets = make(map[uint64]bool)
	}
	for _, task := range p.m.procs {
		if task.exited {
			continue
		}
		for _, r := range task.regions {
			if r.shared != at.shared || at.shared == nil && r.vmID != id {
				continue
			}
			refs++
			// A sparse reservation can span most of the address space.
			add := func(a uint64) {
				if offsets != nil {
					off := r.off + (a - r.start)
					if offsets[off] {
						return
					}
					offsets[off] = true
				}
				pages++
			}
			if (r.end-r.start)/pageSize > uint64(len(task.mapped)) {
				for page := range task.mapped {
					if a := page * pageSize; a >= r.start && a < r.end {
						add(a)
					}
				}
			} else {
				for a := r.start; a < r.end; a += pageSize {
					if task.isMapped(a) {
						add(a)
					}
				}
			}
		}
	}
	pages = min(pages, uint32((at.end-at.start)/pageSize))
	switch {
	case pages == 0 && at.shared != nil && !at.purgeable && p.m.mappedOwner(at.shared) == nil:
		return le32(0, 0, 0, 0, empty)
	case at.forked:
		return le32(id, refs, 0, pages, cow)
	case refs > 1:
		return le32(id, refs, 0, pages, shared)
	default:
		return le32(id, refs, pages, 0, private)
	}
}

// vm_map_query_volatile in XNU visits writable entries at offset zero
// whose objects may be discarded or have already been emptied.
func (p *Process) purgeableInfo(out []byte) {
	var mapped, resident, virtual uint64
	for _, r := range p.regions {
		if !r.purgeable || r.volatile != 1 && r.volatile != 2 || r.prot()&2 == 0 || r.into != 0 {
			continue
		}
		virtual += r.end - r.start
		for page := range p.mapped {
			a := page * pageSize
			if a >= r.start && a < r.end {
				mapped += pageSize
				resident += pageSize
			} else if r.vmID != 0 {
				if other := p.findRegion(a); other != nil && other.vmID == r.vmID {
					resident += pageSize
				}
			}
		}
	}
	copy(out, le64(mapped, resident, virtual))
}
