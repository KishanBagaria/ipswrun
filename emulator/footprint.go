package emulator

// XNU task.c bills internal pages, nonvolatile purgeable objects, IOKit
// mappings and translation tables. The pmap also counts internal pages
// in those objects, so alternate_accounting backs out that overlap.
// limit(diverge): Page grabs count guest faults, tables and cached writes, excluding kernel heap, device page lists and external file-cache activity.
// limit(diverge): Guest purgeable objects are charged per materialized view. XNU can charge a different owner for a shared object.
type physicalMemory struct {
	Tags                                                      tagBalances
	Total                                                     pageLedger
	Interval, Tables, IOKit, Alternate, Volatile, Nonvolatile uint64
	Grabs, UPL, DirtyStart, DirtyTime                         uint64
}

func (p *Process) settleDirtyTime(now uint64) {
	if p.dirtying&dirtyBusy != 0 {
		p.footprint.DirtyTime += uint64(tickDuration(int64(now - p.footprint.DirtyStart)))
		p.footprint.DirtyStart = now
	}
}

func (m *physicalMemory) credit(n uint64) {
	m.Total.Credit += n
	balance := m.Total.balance()
	m.Total.Peak = max(m.Total.Peak, balance)
	m.Interval = max(m.Interval, balance)
}

func (m *physicalMemory) addIOKit(n uint64) {
	m.IOKit += n
	m.credit(n)
}

func (m *physicalMemory) enter(src pageSource) {
	switch src {
	case ioKitPage, ownedPage:
		m.Alternate += pageSize
	case volatilePage:
		m.Alternate += pageSize
		m.Volatile += pageSize
	case purgeablePage:
		m.Alternate += pageSize
		m.Nonvolatile += pageSize
		m.credit(pageSize)
	case anonymousPage, copiedFilePage, namedPage:
		m.credit(pageSize)
	}
}

func (m *physicalMemory) leave(src pageSource) {
	switch src {
	case ioKitPage, ownedPage:
		m.Alternate -= pageSize
	case volatilePage:
		m.Alternate -= pageSize
		m.Volatile -= pageSize
	case purgeablePage:
		m.Alternate -= pageSize
		m.Nonvolatile -= pageSize
		m.Total.Debit += pageSize
	case anonymousPage, copiedFilePage, namedPage:
		m.Total.Debit += pageSize
	}
}

func (p *Process) changeVolatility(r *region, volatile bool) {
	from, to := purgeablePage, volatilePage
	if !volatile {
		from, to = to, from
	}
	lo, hi := r.start/pageSize, r.end/pageSize
	change := func(page uint64) {
		if src, ok := p.mapped[page]; ok && src == from {
			p.footprint.leave(from)
			p.footprint.enter(to)
			p.mapped[page] = to
		}
	}
	// The region's pages, or the process's mapped pages, whichever are fewer: each page is
	// changed alone, so the order is no matter.
	if hi-lo <= uint64(len(p.mapped)) {
		for page := lo; page < hi; page++ {
			change(page)
		}
		return
	}
	for page := range p.mapped {
		if page >= lo && page < hi {
			change(page)
		}
	}
}

// pmap_tt_ledger_credit includes a table descriptor in addition to
// the table page. Measured on arm64 macOS with sparse 32 MiB strides.
// limit(unmeasured): The arm64 table descriptor charge on iOS and older kernels uses the native macOS measurement. Guest tables exclude the root and nested shared-cache tables.
const tableCharge = pageSize + 24

func (p *Process) enterTranslation(page uint64) {
	if p.leafPages == nil {
		p.leafPages = make(map[uint64]uint16)
	}
	leaf := page / tableEntries
	dir := leaf / tableEntries
	if p.dirs[dir/64]&(1<<(dir%64)) == 0 {
		p.dirs.mark(page)
		p.footprint.addTable()
	}
	if p.leafPages[leaf] == 0 {
		p.footprint.addTable()
	}
	p.leafPages[leaf]++
}

func (m *physicalMemory) addTable() {
	m.Grabs++
	m.Tables += tableCharge
	m.credit(tableCharge)
}

func (p *Process) leaveTranslation(page uint64) {
	leaf := page / tableEntries
	p.leafPages[leaf]--
	if p.leafPages[leaf] == 0 {
		delete(p.leafPages, leaf)
		p.footprint.Tables -= tableCharge
		p.footprint.Total.Debit += tableCharge
	}
}

// Older snapshots have no footprint history. Recover current charges
// from resident pages and retained translation directories.
func (p *Process) rebuildFootprint() {
	for _, src := range p.mapped {
		p.footprint.enter(src)
	}
	private, _ := p.taskKernelMemory()
	p.footprint.Tables = private / pageSize * tableCharge
	p.footprint.credit(p.footprint.Tables)
}
