package emulator

import "github.com/KishanBagaria/ipswrun/dyldcache"

// System V shared memory (shmget, shmat, shmdt, shmctl): memory the machine keeps by a number,
// found by a key, that a process puts into its addresses and takes out again. It is kept until
// it is removed and the last process has taken it out. As the kernel's source has it
// (bsd/kern/sysv_shm.c) and as measured on a Mac; an iPhone's kernel is built without it, and
// there the calls stop the run as calls that are not there.

// The kernel's limits, which a Mac was measured to have (kern.sysv.shmmax and the rest).
const (
	shmLargest = 4 << 20 // bytes in one
	shmMost    = 32      // in the machine
	shmEach    = 8       // places one process has them in
	shmAll     = 1024    // pages of 4096 bytes in all of them together, each a whole number of the machine's own pages
)

// What the kernel keeps in a segment's mode beside who may use it.
const (
	shmRemoved   = 0x400
	shmAllocated = 0x800
)

const (
	ipcCreate  = 0o1000
	ipcExcl    = 0o2000
	ipcRead    = 0o400
	ipcWrite   = 0o200
	ipcControl = 0o10000 // to change or remove it: its owner's, its maker's and root's
	shmRdonly  = 0o10000
	shmRound   = 0o20000
)

// segment is one of the machine's 32: free, or shared memory with what is said of it.
type segment struct {
	mode                 uint16 // who may use it, and that it is allocated, and removed
	seq                  uint16 // which use of this place it is: the upper half of its number
	key                  int32
	uid, gid, cuid, cgid uint32
	size                 uint64
	lpid, cpid           int32
	places               int // that processes have it in
	atime, dtime, ctime  int64
	memory               *sharedMemory
}

// sysvShm is what the machine keeps of them all.
type sysvShm struct {
	segments  [shmMost]segment
	lastFree  int // the place last given up, which is the next taken; -1 once it is
	used      int
	committed uint64 // pages of 4096 bytes
}

// attachment is a place a process has a segment in.
type attachment struct {
	at uint64
	id int32
	in bool
}

func (p *Process) noSysV(what string, a []uint64) bool {
	if p.cache.Platform != dyldcache.IOS {
		return false
	}
	p.unimplemented(what+", which an iPhone's kernel is built without", a)
	return true
}

// segment is the one a number names, if it names one that is there and not removed.
func (s *sysvShm) segment(id int32) *segment {
	ix := int(id & 0xffff)
	if ix >= shmMost {
		return nil
	}
	seg := &s.segments[ix]
	if seg.mode&(shmAllocated|shmRemoved) != shmAllocated || uint32(seg.seq) != uint32(id)>>16&0xffff {
		return nil
	}
	return seg
}

// free gives a segment's memory back: it is removed and nobody has it in.
func (s *sysvShm) free(ix int) {
	seg := &s.segments[ix]
	seg.memory.release()
	seg.memory = nil
	s.committed -= align(seg.size, pageSize) / 4096
	s.used--
	seg.mode = 0
	s.lastFree = ix
}

// ipcPermits is the kernel's ipcperm: whether p may do to what has this mode and these owners
// what want says. To change or remove it is its owner's, its maker's and root's. Measured of
// the one who made it; what it says of others is the source's, a process here having one group.
func (p *Process) ipcPermits(mode uint16, uid, gid, cuid, cgid uint32, want uint16) int64 {
	control := want&ipcControl != 0
	want &^= ipcControl
	switch {
	case p.uid == 0:
		return 0
	case p.uid == cuid || p.uid == uid:
		if control || want&mode&0o700 == want {
			return 0
		}
		return -eACCES
	case control:
		return -ePERM
	}
	group, world := mode&0o070<<3, mode&0o007<<6
	inGroup := p.gid == gid
	switch {
	case want&group&world == want:
		return 0
	case want&group != want && inGroup && (gid == cgid || p.gid == cgid):
		return -eACCES
	case want&group == want && (inGroup || gid != cgid && p.gid == cgid):
		return 0
	case want&world != want:
		return -eACCES
	}
	return 0
}

func (p *Process) shmPermits(seg *segment, want uint16) int64 {
	return p.ipcPermits(seg.mode, seg.uid, seg.gid, seg.cuid, seg.cgid, want)
}

// sysShmget is shmget(key, size, flags): the number of the segment a key has, or of one made.
func sysShmget(p *Process, a []uint64) int64 {
	if p.noSysV("shmget", a) {
		return -eNOSYS
	}
	s := &p.m.shm
	key, size, flags := int32(a[0]), a[1], a[2]
	mode := uint16(flags & 0o777)
	if key != 0 { // IPC_PRIVATE is no key
		for ix := range s.segments {
			seg := &s.segments[ix]
			if seg.mode&shmAllocated == 0 || seg.key != key {
				continue
			}
			switch {
			case seg.mode&mode != mode: // every bit asked for has to be one it has
				return -eACCES
			case size > seg.size:
				return -eINVAL
			case flags&(ipcCreate|ipcExcl) == ipcCreate|ipcExcl:
				return -eEXIST
			}
			return int64(seg.seq)<<16 | int64(ix)
		}
		if flags&ipcCreate == 0 {
			return -eNOENT
		}
	}
	switch {
	case size == 0 || size > shmLargest:
		return -eINVAL
	case s.used >= shmMost:
		return -eNOSPC
	case s.committed+align(size, pageSize)/4096 > shmAll:
		return -eNOMEM
	}
	ix := s.lastFree
	if ix < 0 {
		for ix = 0; s.segments[ix].mode&shmAllocated != 0; ix++ {
		}
	}
	memory := p.m.newShared(align(size, pageSize))
	if memory == nil {
		return -eNOMEM
	}
	s.lastFree = -1
	seg := &s.segments[ix]
	*seg = segment{mode: mode | shmAllocated, seq: (seg.seq + 1) & 0x7fff, key: key, uid: p.uid, gid: p.gid, cuid: p.uid, cgid: p.gid, size: size, cpid: int32(p.pid), ctime: p.m.clock.now().Unix(), memory: memory.retain()}
	s.committed += align(size, pageSize) / 4096
	s.used++
	return int64(seg.seq)<<16 | int64(ix)
}

// sysShmat is shmat(number, address, flags): the segment put into the process's addresses,
// where it is asked to be if nothing is there, to be read and written or read only, and never
// run. A process has them in eight places at most.
func sysShmat(p *Process, a []uint64) int64 {
	if p.noSysV("shmat", a) {
		return -eNOSYS
	}
	seg := p.m.shm.segment(int32(a[0]))
	if seg == nil {
		return -eINVAL
	}
	want, deny := uint16(ipcRead|ipcWrite), uint32(4)
	if a[2]&shmRdonly != 0 {
		want, deny = ipcRead, 6
	}
	if errno := p.shmPermits(seg, want); errno != 0 {
		return errno
	}
	slot := -1
	for i := range p.attached {
		if !p.attached[i].in {
			slot = i
			break
		}
	}
	if slot < 0 {
		return -eMFILE
	}
	addr := a[1]
	if a[2]&shmRound != 0 {
		addr &^= pageSize - 1
	} else if addr%pageSize != 0 {
		return -eINVAL
	}
	if a[1] != 0 && (addr < 1<<32 || addr&^tbiMask != 0) { // asked to be in the first 4 GB of all addresses, which a program keeps empty, or by an address with a mark in its top byte: as measured
		return -eNOMEM
	}
	at, ok := p.alloc(align(seg.size, pageSize), allocation{addr: addr, fixed: a[1] != 0, keepOther: true, kind: sharedRegion, shared: seg.memory, name: "System V shared memory", deny: deny})
	if !ok {
		return -eNOMEM
	}
	r := p.findRegion(at)
	r.readOnly, r.noRun = a[2]&shmRdonly != 0, true
	p.attached[slot] = attachment{at: at, id: int32(a[0]), in: true}
	seg.lpid, seg.atime = int32(p.pid), p.m.clock.now().Unix()
	seg.places++
	return int64(at)
}

// letGo is one place of a process's no longer having its segment in: with the last of a
// segment that was removed, the segment goes.
func (p *Process) letGo(at *attachment) {
	s := &p.m.shm
	ix := int(at.id & 0xffff)
	seg := &s.segments[ix]
	at.in = false
	seg.dtime = p.m.clock.now().Unix()
	if seg.places--; seg.places <= 0 && seg.mode&shmRemoved != 0 {
		s.free(ix)
	}
}

// sysShmdt is shmdt(address): what was put in at exactly that address is taken out. What is at
// those addresses now is unmapped, whatever it is, as the kernel does.
func sysShmdt(p *Process, a []uint64) int64 {
	if p.noSysV("shmdt", a) {
		return -eNOSYS
	}
	for i := range p.attached {
		if at := &p.attached[i]; at.in && at.at == a[0] {
			size := align(p.m.shm.segments[at.id&0xffff].size, pageSize)
			p.unmap(at.at, at.at+size)
			p.letGo(at)
			return 0
		}
	}
	return -eINVAL
}

// shmEnds is a process ending, or becoming another program: it has its segments in no longer.
func (p *Process) shmEnds() {
	for i := range p.attached {
		if p.attached[i].in {
			p.letGo(&p.attached[i])
		}
	}
}

// shmSpawned is a program having been started beside the process (posix_spawn): the new
// process has none of its segments in, and the kernel, which makes it as a copy and then takes
// them out of it, says of each that it was taken out now. As measured.
func (p *Process) shmSpawned() {
	for _, at := range p.attached {
		if at.in {
			p.m.shm.segments[at.id&0xffff].dtime = p.m.clock.now().Unix()
		}
	}
}

// shmCopied is a copy of the process having been made: it has each segment in where the
// process has.
func (p *Process) shmCopied(child *Process) {
	child.attached = p.attached
	for _, at := range p.attached {
		if at.in {
			p.m.shm.segments[at.id&0xffff].places++
		}
	}
}

// sysShmctl is shmctl(number, what, buffer): what is said of a segment (IPC_STAT), its owner
// and mode set (IPC_SET), or the segment removed (IPC_RMID): gone at once if nobody has it in,
// and otherwise no longer found, by its key or its number, and gone with the last.
func sysShmctl(p *Process, a []uint64) int64 {
	if p.noSysV("shmctl", a) {
		return -eNOSYS
	}
	s := &p.m.shm
	seg := s.segment(int32(a[0]))
	if seg == nil {
		return -eINVAL
	}
	const (
		remove = 0
		set    = 1
		stat   = 2
		length = 76 // struct shmid_ds, packed to four bytes
	)
	switch int32(a[1]) {
	case stat:
		if errno := p.shmPermits(seg, ipcRead); errno != 0 {
			return errno
		}
		// The last eight bytes are the kernel's own, which a Mac fills with a word of its
		// own that is not known here: they are left as zeros, as the source has them.
		d := make([]byte, length)
		copy(d, le32(seg.uid, seg.gid, seg.cuid, seg.cgid, uint32(seg.mode)|uint32(seg.seq)<<16, uint32(seg.key)))
		copy(d[24:], le64(seg.size))
		copy(d[32:], le32(uint32(seg.lpid), uint32(seg.cpid), uint32(uint16(seg.places))))
		copy(d[44:], le64(uint64(seg.atime), uint64(seg.dtime), uint64(seg.ctime)))
		p.write(a[2], d)
	case set:
		if errno := p.shmPermits(seg, ipcControl); errno != 0 {
			return errno
		}
		d := p.read(a[2], length)
		seg.uid, seg.gid = le.Uint32(d), le.Uint32(d[4:])
		seg.mode = seg.mode&^0o777 | le.Uint16(d[16:])&0o777
		seg.ctime = p.m.clock.now().Unix()
	case remove:
		if errno := p.shmPermits(seg, ipcControl); errno != 0 {
			return errno
		}
		seg.key = 0
		seg.mode |= shmRemoved
		if seg.places <= 0 {
			s.free(int(a[0] & 0xffff))
		}
	default:
		return -eINVAL
	}
	return 0
}
