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
	if source == privateFilePage || source == sharedFilePage {
		return &p.externalPages
	}
	return &p.internalPages
}

func (p *Process) enterPage(page uint64, source pageSource) {
	p.mapped[page] = source
	p.dirs.mark(page)
	if source != untrackedPage {
		p.ledgerFor(source).add()
	}
}

func (p *Process) removePage(page uint64) {
	if source := p.mapped[page]; source != untrackedPage {
		p.ledgerFor(source).Debit += pageSize
	}
	delete(p.mapped, page)
}

// Only the CPU sees the write barrier. mprotect and VM queries use
// the original region permissions.
func (p *Process) pageProt(page uint64, prot uint32) uint32 {
	if p.mapped[page] == privateFilePage {
		return prot &^ protWrite
	}
	return prot
}

func (p *Process) copyFilePage(page uint64) bool {
	if p.mapped[page] != privateFilePage {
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
	p.externalPages.Debit += pageSize
	p.internalPages.add()
	p.mapped[page] = copiedFilePage
	delete(p.along, page)
	return true
}
