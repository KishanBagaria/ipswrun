package emulator

import "syscall"

// XNU vm_object_upl_request credits the task that acquires a page.
// Subsequent writes through any descriptor use the same cached page.
// limit(diverge): UPL accounting treats guest writes as cached until truncation or last unlink. It omits read-ahead, mapped I/O and cache eviction.
func (p *Process) grabWrittenPages(host int, offset int64, n int) {
	if n <= 0 {
		return
	}
	id, _, ok := fileOf(host)
	if !ok {
		return
	}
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
	last := (uint64(offset) + uint64(n) - 1) / pageSize
	for page := uint64(offset) / pageSize; page <= last; page++ {
		if !pages[page] {
			pages[page] = true
			p.footprint.Grabs++
			p.footprint.UPL++
		}
	}
}

// Growing a file does not acquire pages. Shrinking retains the page
// containing the last byte, without undoing the task's previous grabs.
func (m *Machine) trimWrittenPages(host int) {
	if len(m.uplPages) == 0 {
		return
	}
	id, size, ok := fileOf(host)
	if !ok {
		return
	}
	pages := m.uplPages[id]
	if size == 0 {
		delete(m.uplPages, id)
		return
	}
	for page := range pages {
		if page*pageSize >= uint64(size) {
			delete(pages, page)
		}
	}
	if len(pages) == 0 {
		delete(m.uplPages, id)
	}
}
