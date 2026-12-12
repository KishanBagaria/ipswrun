package emulator

import "time"

// Semaphores by name (sem_open): a count that as many waits pass as it holds before one has to
// wait for it to be given back, made, found and taken away by a name, and held by a descriptor,
// which is what the library hands out as the semaphore. A copy of a process shares its
// semaphores with it. As measured on macOS 27.2.1 (tests/kernel/memory/posixipc.c), and from the source
// (bsd/kern/posix_sem.c) where it says so.

type namedSemaphore struct {
	name     string // retained after unlink for PROC_PIDFDPSEMINFO
	id       uint64 // what a thread that waits for it waits on
	value    int
	mode     uint16 // what it was made with, and whose it is
	uid, gid uint32
	waiters  []namedWaiter // in the order they came, which is the order they are let through, as measured
}

// namedWaiter is a thread that waits for a semaphore: of which process, and which wait of the
// thread's it is, since what is given is not for a process that has ended, nor for a wait a
// signal broke off, as measured.
type namedWaiter struct {
	p     *Process
	t     *thread
	order uint64
}

// semFD is an open descriptor for a named POSIX semaphore.
type semFD struct {
	refFD
	sem *namedSemaphore
}

func (f *semFD) accessMode() uint64          { return uint64(f.flags & 3) }
func (semFD) write(*Process, []uint64) int64 { return -eBADF }

const (
	semNameMost  = 30    // a semaphore's name, as measured (31 is refused); the source's limit counts the name's end
	shmNameMost  = 31    // shared memory's
	semValueMost = 32767 // SEM_VALUE_MAX
)

// sysSemOpen is sem_open(name, flags, mode, value): the descriptor of a semaphore of that name,
// made with the value if it is asked for and not there. A name of more than 31 bytes is
// ENAMETOOLONG. A value above the most one holds is EINVAL, from the source.
func sysSemOpen(p *Process, a []uint64) int64 {
	name := p.cstr(a[0])
	s := p.m.semaphores[name]
	switch {
	case len(name) > semNameMost:
		return -eNAMETOOLONG
	case p.full():
		return -eMFILE
	case a[1]&oCreate != 0 && a[3] > semValueMost: // whether or not it is there already, as measured
		return -eINVAL
	case s == nil && a[1]&oCreate == 0:
		return -eNOENT
	case s == nil:
		p.m.pipes++
		s = &namedSemaphore{name: name, id: p.m.pipes, value: int(a[3]), mode: uint16(a[2] & 0o7777), uid: p.uid, gid: p.gid}
		if p.m.semaphores == nil {
			p.m.semaphores = map[string]*namedSemaphore{}
		}
		p.m.semaphores[name] = s
	case a[1]&oCreate != 0 && a[1]&oExcl != 0:
		return -eEXIST
	case !p.allowed(s.mode, s.uid, s.gid, false): // one that its mode does not let be read is not opened, as measured of its owner
		return -eACCES
	}
	f := &semFD{refFD: refFD{refs: 1}, sem: s}
	f.flags = uint32(a[1] & 3)
	f.status().flags = uint32(a[1]) & keptAtOpen
	return int64(p.newFD(f))
}

// semaphoreOf is the semaphore a descriptor holds; none for any other descriptor (EBADF, as
// measured of one that was closed).
func (p *Process) semaphoreOf(n uint64) *namedSemaphore {
	if f, ok := p.fds[n].(*semFD); ok {
		return f.sem
	}
	return nil
}

// sysSemClose is sem_close: the descriptor is given up, and the semaphore is as it was.
func sysSemClose(p *Process, a []uint64) int64 {
	if p.semaphoreOf(a[0]) == nil {
		return -eBADF
	}
	return p.closeFD(a[0])
}

// sysSemUnlink takes the name away: whoever has the semaphore keeps it.
func sysSemUnlink(p *Process, a []uint64) int64 {
	name := p.cstr(a[0])
	switch {
	case len(name) > semNameMost:
		return -eNAMETOOLONG
	case p.m.semaphores[name] == nil:
		return -eNOENT
	case p.m.semaphores[name].mode&3 != 0:
		// The source asks its mode of the caller as if it were what is wanted, which was
		// not measured: it would leave a semaphore on the measuring Mac until it restarts.
		p.unimplemented("sem_unlink of a semaphore made with a mode that lets others write or run it", a)
		return -eNOSYS
	}
	delete(p.m.semaphores, name)
	return 0
}

// sysSemWait takes one of the semaphore's count, waiting for one to be given if there is none.
// A signal that is caught breaks the wait off (EINTR), whatever its handler says of calls being
// made again: measured of one that does not say so, and from the source of one that does.
func sysSemWait(p *Process, a []uint64) int64 {
	s := p.semaphoreOf(a[0])
	switch {
	case s == nil:
		return -eBADF
	case s.value > 0:
		s.value--
		return 0
	}
	p.wait(waitNamed, s.id, time.Time{}, result{})
	s.waiters = append(s.waiters, namedWaiter{p, p.current, p.current.order})
	return 0
}

// sysSemTrywait takes one if there is one, and is EAGAIN if not.
func sysSemTrywait(p *Process, a []uint64) int64 {
	s := p.semaphoreOf(a[0])
	switch {
	case s == nil:
		return -eBADF
	case s.value == 0:
		return -eAGAIN
	}
	s.value--
	return 0
}

// sysSemPost gives one back: to the thread that has waited for it longest, of whichever
// process, or to the count, which has no most, as measured.
func sysSemPost(p *Process, a []uint64) int64 {
	s := p.semaphoreOf(a[0])
	if s == nil {
		return -eBADF
	}
	for len(s.waiters) > 0 {
		w := s.waiters[0]
		s.waiters = s.waiters[1:]
		if t := w.t; !w.p.exited && !w.p.becoming && t.state == waiting && t.kind == waitNamed && t.key == s.id && t.order == w.order { // not one a signal brought back, or that ended
			t.answer = &result{}
			t.wake()
			return 0
		}
	}
	s.value++
	return 0
}

// XNU fill_pseminfo exports psem_usecount as vst_size. Each separate
// sem_open owns one reference, even when the file is duplicated or
// inherited. The directory owns another until unlink.
// limit(diverge): Older snapshots lack the original name of an already unlinked semaphore.
func (p *Process) procSemInfo(s *namedSemaphore, header []byte, buf uint64) int64 {
	open := make(map[*semFD]bool)
	for _, task := range p.m.procs {
		for _, file := range task.fds {
			if f, ok := file.(*semFD); ok && f.sem == s {
				open[f] = true
			}
		}
	}
	refs := len(open)
	if p.m.semaphores[s.name] == s {
		refs++
	}
	var out [1184]byte
	copy(out[:24], header)
	le.PutUint16(out[28:], s.mode)
	le.PutUint32(out[40:], s.uid)
	le.PutUint32(out[44:], s.gid)
	le.PutUint64(out[112:], uint64(refs))
	copy(out[160:], s.name)
	if !p.writes(buf, out[:]) {
		return -eFAULT
	}
	return int64(len(out))
}
