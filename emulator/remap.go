package emulator

import "sort"

// XNU kern_mman.c, mremap_encrypted_sanitize: validate even an empty
// encryption command. The start must be aligned, the length need not be.
func sysMremapEncrypted(p *Process, a []uint64) int64 {
	start, size := a[0], a[1]
	end := start + size
	if start%pageSize != 0 || end < start || size != 0 && align(end, pageSize) <= start {
		return -eINVAL
	}
	switch uint32(a[2]) {
	case 0: // CRYPTID_NO_ENCRYPTION: no mapping is examined or changed
		return 0
	case 1, 2, 16: // application, model, null pager
	default:
		return -eINVAL
	}

	// fill_procregioninfo_onlymappedvnodes searches forward, including
	// when the supplied range is empty (remapcheck.c, start address 0).
	i := sort.Search(len(p.regions), func(i int) bool { return p.regions[i].end > start })
	for _, r := range p.regions[i:] {
		if p.regionFilePath(r) == "" && (r.shared == nil || p.m.mappedOwner(r.shared) == nil) {
			continue
		}
		if size == 0 {
			return 0
		}
		p.unimplemented("mremap_encrypted file pager", a)
		return -eNOSYS
	}
	return -eINVAL
}
