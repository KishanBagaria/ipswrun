package emulator

import "syscall"

type writeLedger struct{ Logical, Invalidated, Physical uint64 }

// XNU vm_object_upl_request credits the task that acquires a page.
// Subsequent writes through any descriptor use the same cached page.
// limit(diverge): UPL accounting treats guest writes as cached until truncation or last unlink. It omits read-ahead, mapped I/O and cache eviction.
func (p *Process) grabWrittenPages(id hostFile, oldSize int64, host int, offset int64, n int) {
	if offset < 0 {
		// write (including O_APPEND) advances the open file's position.
		// pwrite instead supplies the actual starting offset.
		end, err := syscall.Seek(host, 0, 1)
		if err != nil || end < int64(n) {
			return
		}
		offset = end - int64(n)
	}
	if p.m.uplPages == nil {
		p.m.uplPages = make(map[hostFile]map[uint64]bool)
	}
	pages := p.m.uplPages[id]
	if pages == nil {
		pages = make(map[uint64]bool)
		p.m.uplPages[id] = pages
	}
	start, end := uint64(offset), uint64(offset)+uint64(n)
	last := (end - 1) / pageSize
	for page := uint64(offset) / pageSize; page <= last; page++ {
		dirty, cached := pages[page]
		if !cached {
			p.footprint.Grabs++
			p.footprint.UPL++
		}
		// vfs_cluster.c charges cached overwrites by bytes copied and
		// deferred UPL writes by the number of newly dirtied pages.
		if cached && end <= uint64(oldSize) {
			p.usage.writes.Logical += min(end, (page+1)*pageSize) - max(start, page*pageSize)
		} else if !dirty {
			p.usage.writes.Logical += pageSize
		}
		pages[page] = true
	}
}

// limit(diverge): Physical writes charge guest descriptor data at fsync, msync or hole punching. MS_ASYNC and hole-punch accounting timing is unmeasured. Host background writeback and filesystem metadata I/O are not attributed to guest tasks.
func (p *Process) flushWrittenPages(host int) {
	id, size, ok := fileOf(host)
	if !ok {
		return
	}
	p.flushWrittenRange(id, uint64(size), 0, align(uint64(size), pageSize)/pageSize)
}

func (p *Process) flushWrittenRange(id hostFile, size, first, end uint64) (wrote bool) {
	pages := p.m.uplPages[id]
	for page, dirty := range pages {
		if dirty && page >= first && page < end && page*pageSize < size {
			p.usage.writes.Physical += min(pageSize, size-page*pageSize)
			pages[page] = false
			wrote = true
		}
	}
	return wrote
}

// Growing a file does not acquire pages. Shrinking retains the page
// containing the last byte, without undoing the task's previous grabs.
func (p *Process) trimWrittenPages(host int) {
	m := p.m
	if len(m.uplPages) == 0 && len(m.mappedTimes) == 0 {
		return
	}
	id, size, ok := fileOf(host)
	if !ok {
		return
	}
	delete(m.mappedTimes, id)
	pages := m.uplPages[id]
	if size == 0 {
		delete(m.uplPages, id)
		return
	}
	for page, dirty := range pages {
		if page*pageSize >= uint64(size) {
			if dirty {
				p.usage.writes.Invalidated += pageSize
			}
			delete(pages, page)
		}
	}
	if len(pages) == 0 {
		delete(m.uplPages, id)
	}
}
