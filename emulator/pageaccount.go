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
		return prot &^ protWrite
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
			if r.prot() != protRead|protWrite || r.maxProt() != protAll || r.inheritance() != inheritCopy || r.userWires != 0 || r.purgeable || r.kind == fileRegion || r.forked {
				return -eINVAL
			}
		}
		if advice == mark && r.prot()&protWrite == 0 {
			return -ePERM
		}
		if advice != check {
			if r.kind != zeroRegion || r.forked || r.purgeable {
				p.unimplemented("madvise reuse of shared, shadowed or file memory: "+r.name, a)
				return -eNOSYS
			}
			if r.userWires == 0 {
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
	from, to := anonymousPage, reusablePage
	if !mark {
		from, to = to, from
	}
	move := func(page uint64) {
		if p.mapped[page] != from {
			return
		}
		p.ledgerFor(from).Debit += pageSize
		p.ledgerFor(to).add()
		p.mapped[page] = to
		if mark {
			p.footprint.Total.Debit += pageSize
		} else {
			p.footprint.credit(pageSize)
		}
	}
	if last-first > uint64(len(p.mapped)) {
		for page := range p.mapped {
			if page >= first && page < last {
				move(page)
			}
		}
	} else {
		for page := first; page < last; page++ {
			move(page)
		}
	}
}
