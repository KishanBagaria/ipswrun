package emulator

// F_PUNCHHOLE checks the vnode, write access and copyin in that order
// (XNU kern_descrip.c). APFS range checks and cache effects were measured
// separately in tests/kernel/memory/punch.c.
func (p *Process) punchHole(f fd, arg uint64, a []uint64) int64 {
	if !adviceVnode(f) {
		return -eBADF
	}
	if f.accessMode() == 0 && (isPlainFD(f) || f.base().flags&3 == 0) {
		return -ePERM
	}
	if !p.readableAll(arg, 24) {
		return -eFAULT
	}
	b := p.read(arg, 24)
	if _, fifo := f.(*pipeFD); fifo {
		// fifo_ioctl with zero file flags selects neither end, as measured.
		return 0
	}
	hf, ok := f.(*hostFileFD)
	if !ok || !hf.isRegularFile() {
		if ok && hf.path == "/dev/null" {
			return -eNODEV
		}
		p.unimplemented("F_PUNCHHOLE on an unmeasured special vnode", a)
		return -eINVAL
	}
	flags, reserved := le.Uint32(b), le.Uint32(b[4:])
	off, n := int64(le.Uint64(b[8:])), int64(le.Uint64(b[16:]))
	const limit = 1 << 55
	switch {
	case flags&^1 != 0 || reserved != 0:
		return -eINVAL
	case flags == 1:
		if p.uid == 0 {
			p.unimplemented("F_PUNCHHOLE flag 1 as root", a)
		}
		return -ePERM
	case off < 0 || n < 0:
		return -eINVAL
	case off >= limit || n >= limit-off:
		return -eRANGE
	}
	id, size, ok := fileOf(hf.host)
	if !ok {
		return -eBADF
	}
	if n == 0 || off >= size {
		return 0
	}
	end := min(off+n, size)
	// Writeback and eviction cover whole VM pages even for a subpage
	// hole. APFS checks block alignment only after this step.
	first, last := uint64(off)/pageSize, align(uint64(end), pageSize)/pageSize
	mf := p.m.mappedFiles[id]
	if mf != nil && int64(len(mf.shadow)) != size {
		p.unimplemented("F_PUNCHHOLE after a mapped file changed size outside the guest", a)
		return -eINVAL
	}
	wrote := p.flushWrittenRange(id, uint64(size), first, last)
	for page := range p.m.uplPages[id] {
		if page >= first && page < last {
			delete(p.m.uplPages[id], page)
		}
	}
	if mf != nil {
		// Even if the range is rejected later, writing back a dirty
		// mapped page advances the file time (punch.c).
		advance := false
		for page := range mf.unsynced {
			if uint64(page) >= first && uint64(page) < last {
				advance = true
				break
			}
		}
		mf.store(advance)
		if mf.evicted == nil {
			mf.evicted = make(map[uint64]bool)
		}
		var pages []uint64
		for page := first; page < last; page++ {
			if mf.unsynced[int(page)] {
				wrote = true
				delete(mf.unsynced, int(page))
			}
			if _, present := mf.shared.references[page]; present {
				pages = append(pages, page)
				delete(mf.shared.references, page)
			}
			mf.evicted[page] = true
		}
		p.m.resetMappedPages(mf, pages, true)
	}
	if wrote {
		p.m.vnodeTold(id, noteWrite)
	}
	if off%4096 != 0 || end != size && end%4096 != 0 {
		return -eINVAL
	}
	if err := hostPunchRange(hf.host, off, end-off); err != nil {
		return hostErrno(err)
	}
	if mf != nil {
		// The hole is zeros in the mapping too, but for what the guest stored there meanwhile
		// (see load).
		mergeFile(mf.shared.data, mf.shadow[off:end], make([]byte, end-off), int(off))
		clear(mf.shadow[off:end])
	}
	p.m.fileChangedHost(hf.host)
	return 0
}
