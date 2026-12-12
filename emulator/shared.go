package emulator

import (
	"golang.org/x/sys/unix"
	"os"
	"syscall"
)

// Memory that is shared is the host's: each mapping of it, in one process or in several, is
// given the same pages, so what is written through one is read through the others. It is what
// shm_open names, where a daemon and its clients keep the counters by which a client sees,
// without asking, that something has changed. And it is what memory becomes once a port names
// it (mach_make_memory_entry) or it is mapped a second time (mach_vm_remap).

const (
	oCreate    = 0x200
	oExcl      = 0x800
	oDirectory = 0x100000
	oCloexec   = 0x01000000
	oClofork   = 0x08000000
	mapShared  = 0x1
)

// sharedMemory is memory of the host's that mappings share. It is kept for as long as anything
// refers to it: a mapping, an open descriptor, a port that names it, or the name shm_open knows
// it by.
type sharedMemory struct {
	// mmap tracks references by object offset. False means resident but
	// no longer referenced after fsync. Nil is an untracked VM object.
	references map[uint64]bool
	owner      *memoryOwner
	vmID       uint32
	data       []byte // a whole number of pages
	refs       int
	// home is the kexts' address of the memory once the host's graphics devices were shown
	// it: data is then of the devices' memory, not the memory's own (see gfxAdopt).
	home uint64
	// Of one with a name: what it was made with and whose it is, and that it has been given
	// its size, which is done once, be it none.
	shmName  string
	mode     uint16
	uid, gid uint32
	sized    bool
}

// newShared is shared memory of a size, zeroed, that nothing refers to yet. With no size it is
// memory still to be given one (see resize). Nil if the host has none of that size to give.
func (m *Machine) newShared(size uint64) *sharedMemory {
	s := &sharedMemory{}
	if size > 0 && s.resize(size) != 0 {
		return nil
	}
	m.shared = append(m.shared, s)
	return s
}

// resize is ftruncate: it gives the memory its size, once.
func (s *sharedMemory) resize(size uint64) int64 {
	size = align(size, max(pageSize, uint64(os.Getpagesize())))
	switch {
	case s.sized: // once only, even to the size it has or from none: as measured
		return -eINVAL
	case size == 0:
		s.sized = true
		return 0
	case size > 1<<30:
		stopf("shared memory of more than a gigabyte (%d bytes): the host is not asked for that much", size)
	}
	s.sized = true
	data, err := syscall.Mmap(-1, 0, int(size), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE|syscall.MAP_NORESERVE)
	if err != nil {
		return -eNOMEM
	}
	s.data = data
	return 0
}

func (s *sharedMemory) retain() *sharedMemory {
	s.refs++
	return s
}

// release ends one reference, and with the last gives the memory back to the host.
func (s *sharedMemory) release() {
	if s.refs--; s.refs <= 0 {
		s.free()
	}
}

func (s *sharedMemory) free() {
	if o := s.owner; o != nil {
		o.charge(uint64(len(o.pages))*pageSize, false)
		s.owner = nil
	}
	switch {
	case s.data == nil:
	case s.home != 0:
		// The span it is in stays the devices': its pages are given back, and the address is
		// not used again.
		unix.Madvise(s.data, unix.MADV_FREE)
	default:
		syscall.Munmap(s.data)
	}
	s.data = nil
}

// window reports whether whole pages from off, length long, are all within the memory.
func (s *sharedMemory) window(off, length uint64) bool {
	return off%pageSize == 0 && length > 0 && off <= uint64(len(s.data)) && align(length, pageSize) <= uint64(len(s.data))-off
}

// newSharedUnbounded is like newShared without the 1 GiB POSIX shm_open cap, used for mapped
// files backed by MAP_NORESERVE host virtual memory that can grow dynamically.
func (m *Machine) newSharedUnbounded(size uint64) *sharedMemory {
	size = align(size, max(pageSize, uint64(os.Getpagesize())))
	data, err := syscall.Mmap(-1, 0, int(size), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE|syscall.MAP_NORESERVE)
	if err != nil {
		return nil
	}
	s := &sharedMemory{data: data, sized: true}
	m.shared = append(m.shared, s)
	return s
}

// grow replaces s.data with a larger MAP_NORESERVE host reservation after callers have unmapped
// all live engine mappings to the old backing. If keepOld is true (an exited engine still holds a
// stale host pointer until Machine.Close), the old backing is kept in m.shared to be freed at Close.
func (m *Machine) growShared(s *sharedMemory, size uint64, keepOld bool) bool {
	size = align(size, max(pageSize, uint64(os.Getpagesize())))
	data, err := syscall.Mmap(-1, 0, int(size), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE|syscall.MAP_NORESERVE)
	if err != nil {
		return false
	}
	if s.home != 0 {
		stopf("shared memory the host's graphics devices were shown (at %#x) is grown: it cannot be moved from where they have it", s.home)
	}
	old := s.data
	s.data = data
	if old != nil {
		if keepOld {
			m.shared = append(m.shared, &sharedMemory{data: old})
		} else {
			syscall.Munmap(old)
		}
	}
	return true
}

// span is a stretch of shared memory.
type span struct {
	of        *sharedMemory
	off, size uint64
	maxProt   uint32 // maximum protection permitted when mapped through a memory entry port
}

// share makes the pages a stretch of the process's memory is in memory that can be mapped again,
// and returns it: what the pages hold moves to memory of the host's, which the pages then are.
// Nil for a stretch that is not all memory the process has, that is of the shared cache, which
// stays what it is, or that is shared in part already: making it one would cut the part that is
// shared off from whoever shares it. Preserves per-subrange protections and max protections.
func (p *Process) share(addr, size uint64) *span {
	start := addr &^ (pageSize - 1)
	size = align(addr+size, pageSize) - start
	first := p.findRegion(start)
	if first != nil && first.kind == sharedRegion && start+size <= first.end {
		return &span{first.shared, first.off + (start - first.start), size, first.maxProt()} // it is already
	}
	maxProt := uint32(protAll)
	for at := start; at < start+size; {
		r := p.findRegion(at)
		if r == nil || r.kind == cacheRegion || r.kind == sharedRegion {
			return nil
		}
		maxProt &= r.maxProt()
		at = r.end
	}
	s := p.m.newShared(size)
	if s == nil {
		return nil
	}
	p.split(start)
	p.split(start + size)
	for _, r := range p.overlaps(start, start+size) {
		if r.inherits == 0 {
			r.inherits = uint8(r.inheritance() + 1)
		}
		offBase := r.start - start
		for a := r.start; a < r.end; a += pageSize {
			dst := s.data[offBase+(a-r.start) : offBase+(a-r.start)+pageSize]
			if p.isMapped(a) {
				if err := p.uc.memReadInto(a, dst); err != nil {
					stopf("share %#x: %v", a, err)
				}
				p.uc.memUnmap(a, pageSize)
				if src := p.mapped[a/pageSize]; src == privateFilePage || src == reusablePage {
					p.ledgerFor(src).Debit += pageSize
					p.internalPages.add()
					p.footprint.credit(pageSize)
					p.mapped[a/pageSize] = anonymousPage
				}
				p.uc.memMapHost(a, s.data, offBase+(a-r.start), pageSize, r.prot())
			} else if r.kind == fileRegion {
				if o := r.off + (a - r.start); r.file != nil {
					data, err := away(p.m.clock, func() ([]byte, error) { return r.file.Pread(int64(o), int64(pageSize)) })
					if err != nil {
						stopf("page in %s: %v", r.name, err)
					}
					copy(dst, data)
				} else if o < uint64(len(r.data)) {
					copy(dst, r.data[o:min(o+pageSize, uint64(len(r.data)))])
				}
			}
		}
		r.kind = sharedRegion
		r.shared = s.retain()
		r.off = offBase
		r.data, r.file = nil, nil
	}
	p.uc.forgetTranslations()
	return &span{s, 0, size, maxProt}
}

// shmFile is an open POSIX shared-memory descriptor created by shm_open.
type shmFile struct {
	fdBase
	shared *sharedMemory
}

func (f *shmFile) accessMode() uint64              { return uint64(f.flags & 3) }
func (f *shmFile) pwrite(*Process, []uint64) int64 { return -eSPIPE }
func (f *shmFile) selectCheck(bool) (bool, bool)   { return true, true }
func (f *shmFile) polled(_ *Process, events uint16) (uint16, bool) {
	return events & (pollReading | pollWriting), true
}
func (f *shmFile) size() int64 { return int64(len(f.shared.data)) }
func (f *shmFile) pread(_ *Process, off, n uint64) ([]byte, int64) {
	off = min(off, uint64(len(f.shared.data)))
	return f.shared.data[off:min(off+min(n, 1<<40), uint64(len(f.shared.data)))], 0
}
func (f *shmFile) retain() {
	f.status().descriptors++
	f.shared.retain()
}
func (f *shmFile) release() {
	f.status().descriptors--
	f.shared.release()
}
func (f *shmFile) isShared() bool { return f.status().descriptors > 1 }
func (f *shmFile) drop(*Process)  { f.release() }
func (f *shmFile) ftruncate(_ *Process, length uint64) int64 {
	return f.shared.resize(length)
}
func (f *shmFile) fstat(*Process) ([]byte, int64) {
	// Shared memory with a name: its mode with no kind of file, whose it is and its size,
	// and nothing else, as measured.
	b := make([]byte, 144)
	le.PutUint16(b[4:], f.shared.mode)
	le.PutUint32(b[16:], f.shared.uid)
	le.PutUint32(b[20:], f.shared.gid)
	le.PutUint64(b[96:], uint64(len(f.shared.data)))
	return b, 0
}

// sysShmOpen opens memory by name, making it if asked to. Nothing has any before a guest makes it.
func sysShmOpen(p *Process, a []uint64) int64 {
	name := p.cstr(a[0])
	s := p.m.named[name]
	p.note("  shm_open %s", name)
	const truncate = 0x400 // O_TRUNC
	switch {
	case len(name) > shmNameMost: // 31 bytes at most: measured of 31, 32 and 40
		return -eNAMETOOLONG
	case name == "" || a[1]&3 == 3: // as measured
		return -eINVAL
	case p.full():
		return -eMFILE
	case s == nil && a[1]&oCreate == 0:
		return -eNOENT
	case s == nil:
		s = p.m.newShared(0).retain()
		s.shmName = name
		s.mode, s.uid, s.gid = uint16(a[2]&0o7777), p.uid, p.gid
		p.m.named[name] = s
	case a[1]&truncate != 0 && s.sized: // as measured
		return -eINVAL
	case a[1]&truncate != 0:
		p.unimplemented("shm_open with O_TRUNC of memory that has no size yet", a)
		return -eNOSYS
	case !p.allowed(s.mode, s.uid, s.gid, a[1]&3 != 0): // by its mode, as a file's: measured of its owner
		return -eACCES
	case a[1]&oCreate != 0 && a[1]&oExcl != 0:
		return -eEXIST
	}
	f := &shmFile{fdBase: fdBase{flags: uint32(a[1] & 3)}, shared: s}
	f.retain()
	n := p.newFD(f)
	p.cloexec[n] = true // as measured
	return int64(n)
}

// sysShmUnlink takes the name away. Whoever has the memory open or mapped keeps it.
func sysShmUnlink(p *Process, a []uint64) int64 {
	name := p.cstr(a[0])
	s := p.m.named[name]
	switch {
	case name == "" || len(name) > shmNameMost: // as measured
		return -eINVAL
	case s == nil:
		return -eNOENT
	}
	delete(p.m.named, name)
	s.release()
	return 0
}

// allowed says whether p may read, or read and write, what has a mode and an owner, as a file's
// mode says: by the owner's bits for its owner, the group's for one of its group, the others'
// for anyone else, and all to root. Measured of the owner; the rest is the source's.
func (p *Process) allowed(mode uint16, uid, gid uint32, write bool) bool {
	bits := mode & 7
	switch {
	case p.uid == 0:
		return true
	case p.uid == uid:
		bits = mode >> 6 & 7
	case p.gid == gid:
		bits = mode >> 3 & 7
	}
	return bits&4 != 0 && (!write || bits&2 != 0)
}

// mapShared is mmap of shared memory, shared: the mapping is the memory itself, denied deny.
func (p *Process) mapShared(s *sharedMemory, addr, length, off uint64, fixed bool, deny uint32) int64 {
	if !s.window(off, length) {
		return -eINVAL
	}
	start, ok := p.alloc(length, allocation{addr: addr, fixed: fixed, kind: sharedRegion, shared: s, off: off, name: "shared memory", deny: deny})
	if !ok {
		return -eNOMEM
	}
	return int64(start)
}
