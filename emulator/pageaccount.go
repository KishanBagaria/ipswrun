package emulator

// File-backed pages start external. XNU pmap_enter charges the new
// internal page on a private write, even if the stored bytes are identical.
type pageSource uint8

const (
	untrackedPage pageSource = iota // backend pages and older snapshots
	anonymousPage
	privateFilePage
	sharedFilePage
	copiedFilePage
	reusablePage
	ioKitPage
	purgeablePage
	volatilePage
	ownedPage
	namedPage              // plain named object, billed to each mapping
	writableSharedFilePage // first write observed since the last sync
)

// limit(diverge): Page ledgers count materialized guest mappings. Prefetch of adjacent image pages, fork copies and guest cache mappings can differ from XNU.
type pageLedger struct {
	Credit, Debit, Peak uint64
}

func (l *pageLedger) balance() uint64 { return l.Credit - l.Debit }
func (l *pageLedger) add() {
	l.Credit += pageSize
	l.Peak = max(l.Peak, l.balance())
}

func (p *Process) ledgerFor(source pageSource) *pageLedger {
	if source == privateFilePage || source == sharedFilePage || source == writableSharedFilePage {
		return &p.externalPages
	}
	if source == reusablePage {
		return &p.reusablePages
	}
	return &p.internalPages
}

func (p *Process) enterPage(page uint64, source pageSource) {
	p.mapped[page] = source
	if source != untrackedPage {
		p.enterTranslation(page)
		p.footprint.enter(source)
		if source == anonymousPage || source == copiedFilePage || source == purgeablePage || source == volatilePage {
			p.footprint.Grabs++
		}
		p.ledgerFor(source).add()
	}
}

func (p *Process) removePage(page uint64) {
	if source := p.mapped[page]; source != untrackedPage {
		p.ledgerFor(source).Debit += pageSize
		p.footprint.leave(source)
		p.leaveTranslation(page)
	}
	delete(p.mapped, page)
}

// Only the CPU sees the write barrier. mprotect and VM queries use
// the original region permissions.
func (p *Process) pageProt(page uint64, prot uint32) uint32 {
	if p.mapped[page] == privateFilePage || p.mapped[page] == sharedFilePage {
		return pageAccess(prot) &^ protWrite // until the first write, which may read too
	}
	return prot
}

// A private write incurs a copy. A shared write keeps the external
// mapping and dirties the file page even if the bytes don't change.
func (p *Process) writeFilePage(page uint64) bool {
	source := p.mapped[page]
	if source != privateFilePage && source != sharedFilePage {
		return false
	}
	r := p.findRegion(page * pageSize)
	if r == nil || r.deny&protWrite != 0 {
		return false
	}
	p.uc.memProtect(page*pageSize, pageSize, r.prot())
	if !p.uc.nativeMMU() {
		p.uc.forgetTranslations()
	}
	delete(p.along, page)
	if source == sharedFilePage {
		mf := p.m.mappedOwner(r.shared)
		mf.unsynced[int((r.off+page*pageSize-r.start)/pageSize)] = true
		p.mapped[page] = writableSharedFilePage
		return true
	}
	p.externalPages.Debit += pageSize
	p.internalPages.add()
	p.footprint.enter(copiedFilePage)
	p.footprint.Grabs++
	p.mapped[page] = copiedFilePage
	return true
}

// sharedAnonymous says whether r maps memory of no file that mappings share and that is no
// one's but theirs: a memory entry's, mach_vm_remap's, VM_INHERIT_SHARE's or System V's.
func (r *region) sharedAnonymous() bool {
	return r.kind == sharedRegion && !r.ioKit && r.shared.references == nil && r.shared.owner == nil
}

// XNU vm_map_{reusable_pages,reuse_pages,can_reuse} checks for holes
// before processing individual entries. pmap moves the charge without
// removing the mapping. Even writing the page leaves it reusable.
func (p *Process) adviseReuse(a []uint64) int64 {
	const (
		mark  = 7
		reuse = 8
		check = 9
	)
	addr, size, advice := a[0]&tbiMask, a[1], a[2]
	if addr >= vaLimit || size > vaLimit-addr {
		return -eINVAL
	}
	if size == 0 {
		return 0
	}
	start, end := addr&^(pageSize-1), align(addr+size, pageSize)
	for at := start; at < end; {
		r := p.findRegion(at)
		if r == nil {
			return -eINVAL
		}
		at = r.end
	}
	for at := start; at < end; {
		r := p.findRegion(at)
		next := min(r.end, end)
		switch r.tag {
		case 1, 2, 3, 6, 7, 8, 9: // vm_map_entry_is_reusable checks malloc tags more strictly
			// limit(diverge): memory a copy of the process has copy-on-write is EINVAL for every malloc tag; macOS 27.2.1 gave EINVAL for tag 2 but success for tag 3, its object then being the copy's or not.
			if r.prot() != protRead|protWrite || r.maxProt() != protAll || r.inheritance() != inheritCopy || r.userWires != 0 || r.purgeable || r.kind == fileRegion || r.forked {
				return -eINVAL
			}
		}
		if advice == mark && r.prot()&protWrite == 0 {
			return -ePERM
		}
		if advice != check {
			switch {
			case r.forked || r.purgeable:
				p.unimplemented("madvise reuse of memory that is copy-on-write with a copy of the process, or that may be emptied: "+r.name, a)
				return -eNOSYS
			case r.kind == fileRegion && (r.fileMap || r.file != nil):
				// A private mapping of a file is its own object over the file's, which
				// vm_map_reusable_pages leaves alone: success and no page changes, read or
				// written (measured on macOS 27.2.1).
			case r.ioKit:
				// An IOKit mapping is left alone too: vm_map_reusable_pages skips an entry billed
				// as IOKit's, and an IOSurface's pages, touched, stayed internal on macOS 27.2.1.
				// limit(unmeasured): measured of an IOSurface's memory only, not of other IOKit memory descriptors.
			case r.sharedAnonymous():
				if !p.reuseShared(r, at, next, advice == mark) {
					p.unimplemented("madvise reuse of shared memory that one of its mappings has wired: "+r.name, a)
					return -eNOSYS
				}
			case r.kind != zeroRegion:
				p.unimplemented("madvise reuse of a mapped file, of named shared memory or of memory of no file it was not measured for: "+r.name, a)
				return -eNOSYS
			case r.userWires == 0:
				if advice == mark {
					p.mincorePageWise()
				}
				p.transferReusable(at/pageSize, next/pageSize, advice == mark)
			}
			if advice == mark && (r.tag == 3 || r.tag == 9) {
				r.tag = 8
			} else if advice == reuse && r.tag == 8 {
				r.tag = 9
			}
		}
		at = next
	}
	return 0
}

func (p *Process) transferReusable(first, last uint64, mark bool) {
	if last-first > uint64(len(p.mapped)) {
		for page := range p.mapped {
			if page >= first && page < last {
				p.moveReusable(page, mark)
			}
		}
	} else {
		for page := first; page < last; page++ {
			p.moveReusable(page, mark)
		}
	}
}

// moveReusable moves the charge for a resident anonymous page to the reusable ledger, or back,
// and reports whether the page was one to move.
func (p *Process) moveReusable(page uint64, mark bool) bool {
	from, to := anonymousPage, reusablePage
	if !mark {
		from, to = to, from
	}
	if p.mapped[page] != from {
		return false
	}
	p.ledgerFor(from).Debit += pageSize
	p.ledgerFor(to).add()
	p.mapped[page] = to
	if mark {
		p.footprint.Total.Debit += pageSize
	} else {
		p.footprint.credit(pageSize)
	}
	return true
}

// reuseShared marks the pages of anonymous memory that mappings share reusable, or reused,
// from start to end of r. XNU marks the object's resident pages, not the mapping's: a page
// shared by a memory entry, mach_vm_remap or VM_INHERIT_SHARE moves between the internal and
// reusable ledgers in every mapping that has it, in this process or another, and a mapping
// that first touches it later counts it reusable from the start (pmap_enter_options_check),
// as measured on macOS 27.2.1 (tests/kernel/system/reuseshared.c). False, and nothing
// changed, if a mapping of these pages is wired.
// limit(unmeasured): a shared page that no mapping has resident is not marked, though XNU marks it if the shared object still holds it.
func (p *Process) reuseShared(r *region, start, end uint64, mark bool) bool {
	s := r.shared
	lo, hi := r.off+(start-r.start), r.off+(end-r.start)
	type mapping struct {
		q  *Process
		qr *region
	}
	var all []mapping
	for _, q := range p.m.live() {
		for _, qr := range q.regions {
			if qr.shared == s && qr.off < hi && lo < qr.off+(qr.end-qr.start) {
				if qr.userWires != 0 {
					return false
				}
				all = append(all, mapping{q, qr})
			}
		}
	}
	gone := map[*Process]bool{}
	for o := lo / pageSize; o < hi/pageSize; o++ {
		moved := false
		for _, m := range all {
			if at := m.qr.start + o*pageSize - m.qr.off; o*pageSize >= m.qr.off && at < m.qr.end {
				// What came in beside a page touched is let go first, so that only the pages
				// touched are marked, as for memory of the process's own (see mincorePageWise).
				if mark && m.q.letGoBeside(at/pageSize) {
					gone[m.q] = true
					continue
				}
				moved = m.q.moveReusable(at/pageSize, mark) || moved
			}
		}
		switch {
		case !mark:
			delete(s.reusable, o)
		case moved:
			s.markReusable(o)
		}
	}
	for q := range gone {
		q.uc.forgetTranslations()
	}
	return true
}

// markReusable says that the memory's page, by its offset in pages, is reusable for each mapping
// of it, so that one that touches it later counts it so.
func (s *sharedMemory) markReusable(page uint64) {
	if s.reusable == nil {
		s.reusable = map[uint64]bool{}
	}
	s.reusable[page] = true
}
