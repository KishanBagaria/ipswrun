package emulator

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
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
	file       *mappedFile // external object, including aliases made by Mach
	owner      *memoryOwner
	vmID       uint32
	data       []byte // a whole number of pages
	refs       int
	// reusable is the pages, by object page, that MADV_FREE_REUSABLE made reusable for every
	// mapping of them (see reuseShared).
	reusable map[uint64]bool
	// home is the kexts' address of the memory once the host's graphics devices were shown
	// it: data is then of the devices' memory, not the memory's own (see gfxAdopt).
	home uint64
	// Of one with a name: what it was made with and whose it is, and that it has been given
	// its size, which is done once, be it none.
	shmName  string
	shmOpens int // descriptor references to the POSIX object, including duplicates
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
	if int64(size) < 0 {
		return -eINVAL
	}
	size = align(size, max(pageSize, uint64(os.Getpagesize())))
	switch {
	case s.sized: // once only, even to the size it has or from none: as measured
		return -eINVAL
	case size == 0:
		s.sized = true
		return 0
	case int64(size) < 0:
		return -eNOMEM
	}
	// Reserve address space only. A failed allocation leaves the object
	// unsized, as in pshm_truncate's PSHM_ALLOCATING error path.
	data, err := syscall.Mmap(-1, 0, int(size), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE|syscall.MAP_NORESERVE)
	if err != nil {
		return -eNOMEM
	}
	s.data, s.sized = data, true
	return 0
}

func (s *sharedMemory) retain() *sharedMemory {
	s.refs++
	return s
}

// release ends one reference, and with the last gives the memory back to the host.
func (s *sharedMemory) release() { s.releaseBy(nil) }

// XNU vm_object_deallocate notifies the pager when only its named
// reference remains. The last user can be a Mach memory entry port or
// a kernel mapping, as well as a region in a process's address space.
func (s *sharedMemory) releaseBy(p *Process) {
	// A process gives up a region (addRegion). References held by
	// ports, the kernel and descriptors go through release with nil.
	if p != nil && s.file != nil {
		p.sharedFileRegions--
	}
	s.refs--
	if s.refs <= 0 {
		s.free()
	} else if mf := s.file; mf != nil && s.refs == 1 {
		if p == nil {
			p = mf.machine.running
		}
		mf.unmapper = p
		// A fixed mapping can take a new reference in this same call.
		mf.machine.settleLater()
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
	s.references, s.reusable, s.file = nil, nil, nil
}

// window reports whether whole pages from off, length long, are all within the memory.
func (s *sharedMemory) window(off, length uint64) bool {
	return off%pageSize == 0 && length > 0 && off <= uint64(len(s.data)) && length <= uint64(len(s.data))-off
}

// growShared moves the used prefix to a larger MAP_NORESERVE reservation
// once all live engine mappings are gone. An exited engine may hold a
// stale pointer until Machine.Close, in which case keep its backing too.
func (m *Machine) growShared(s *sharedMemory, used, size uint64, keepOld bool) bool {
	size = align(size, max(pageSize, uint64(os.Getpagesize())))
	data, err := syscall.Mmap(-1, 0, int(size), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE|syscall.MAP_NORESERVE)
	if err != nil {
		return false
	}
	if s.home != 0 {
		stopf("shared memory the host's graphics devices were shown (at %#x) is grown: it cannot be moved from where they have it", s.home)
	}
	old := s.data
	// load merges only bytes that changed since the last read. Keep
	// both unchanged file bytes and stores the guest has yet to sync.
	copy(data, old[:used])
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
		if r == nil || r.kind == reservedRegion || r.kind == cacheRegion || r.kind == sharedRegion {
			return nil
		}
		maxProt &= r.maxProt()
		at = r.end
	}
	// What of a file is to be shared is read first: a read that fails leaves the memory as it
	// was, not shared (see readfail.go).
	read := map[uint64][]byte{}
	for a := start; a < start+size; a += pageSize {
		if r := p.findRegion(a); r.kind == fileRegion && r.file != nil && !p.isMapped(a) {
			o := r.off + (a - r.start)
			data, err := away(p.m.clock, func() ([]byte, error) { return r.file.Pread(int64(o), int64(pageSize)) })
			if err != nil {
				p.readFailed(fmt.Sprintf("page in %s: %v", r.name, err), "not shared")
				return nil
			}
			read[a] = data
		}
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
				p.rehome(a, s, offBase+(a-r.start), r.prot())
			} else if r.kind == fileRegion {
				if o := r.off + (a - r.start); r.file != nil {
					copy(dst, read[a])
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

// rehome makes the process's page at a, which is here, the memory's page at off, which holds
// what it does. It stays the process's to account for: a clean page of a file's is then its own,
// and one it made reusable is reusable for every mapping of the memory (as measured on macOS
// 27.2.1: tests/kernel/system/reuseshared.c).
func (p *Process) rehome(a uint64, s *sharedMemory, off uint64, prot uint32) {
	p.uc.memUnmap(a, pageSize)
	switch p.mapped[a/pageSize] {
	case privateFilePage:
		p.ledgerFor(privateFilePage).Debit += pageSize
		p.internalPages.add()
		p.footprint.credit(pageSize)
		p.mapped[a/pageSize] = anonymousPage
	case reusablePage:
		s.markReusable(off / pageSize)
	}
	p.uc.memMapHost(a, s.data, off, pageSize, prot)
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
	f.shared.shmOpens++
	f.shared.retain()
}
func (f *shmFile) release() {
	f.status().descriptors--
	f.shared.shmOpens--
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
	case name == "" || a[1]&1 != 0: // write-only and access mode 3 both fail (shmstate.c)
		return -eINVAL
	case p.full():
		return -eMFILE
	case s == nil && a[1]&oCreate == 0:
		return -eNOENT
	case s == nil:
		s = p.m.newShared(0).retain()
		s.shmName = name
		s.references = make(map[uint64]bool)
		s.mode, s.uid, s.gid = uint16(a[2]&0o7777), p.uid, p.gid
		p.m.named[name] = s
	case a[1]&oCreate != 0 && a[1]&oExcl != 0:
		return -eEXIST
	case a[1]&truncate != 0 && s.sized:
		// O_TRUNC before the first ftruncate leaves the size unset.
		return -eINVAL
	case !p.ipcAccess(s.mode, s.uid, s.gid, uint16(a[1]&3)+1):
		return -eACCES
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
	if p.uid != s.uid && !p.ipcAccess(s.mode, s.uid, s.gid, 2) {
		return -eACCES
	}
	delete(p.m.named, name)
	s.release()
	return 0
}

// XNU posix_cred_access first tries the owner's complete request,
// then group or world permissions, even for the owner. It never
// combines partial grants. Access uses FREAD and FWRITE bits.
// limit(unmeasured): POSIX IPC permission checks for other users and root follow XNU. shmstate.c measures the creator and group fallback.
func (p *Process) ipcAccess(mode uint16, uid, gid uint32, access uint16) bool {
	want := (access&1)<<2 | access&2
	if p.uid == 0 || p.uid == uid && (mode>>6)&want == want {
		return true
	}
	if p.inGroup(gid) {
		mode >>= 3
	}
	return mode&want == want
}

// mapShared is mmap of shared memory, shared: the mapping is the memory itself, denied deny.
func (p *Process) mapShared(s *sharedMemory, addr, length, off uint64, fixed bool, deny uint32) int64 {
	if !s.window(off, length) {
		return -eINVAL
	}
	if fixed && fixedInReservation(addr, length) {
		return -eACCES
	}
	start, ok := p.alloc(length, allocation{addr: addr, fixed: fixed, kind: sharedRegion, shared: s, off: off, name: "shared memory", deny: deny})
	if !ok {
		return -eNOMEM
	}
	return int64(start)
}
