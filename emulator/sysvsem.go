package emulator

import (
	"slices"
	"time"
)

// System V semaphores (semget, semop, semctl): sets of counters the machine keeps by a number,
// found by a key, that processes add to, take from and wait on, several at once or none of
// them. What a process did and asked to have undone is undone when it ends or becomes another
// program. As the kernel's source has it (bsd/kern/sysv_sem.c) and as measured on a Mac; an
// iPhone's kernel is built without them, and there the calls stop the run.

// The kernel's limits, which a Mac was measured to have (kern.sysv.semmns and the rest,
// and struct seminfo via kern.sysv.ipcs.sem).
const (
	semMap      = 30    // unused historical map size (SEMMAP)
	semMniInc   = 32    // sema array growth increment (SEMMNI_INC)
	semMnsInc   = 64    // sem_pool growth increment (SEMMNS_INC)
	semMnuInc   = 32    // semu array growth increment (SEMMNU_INC)
	semMost     = 87381 // counters in a set, counters in all, and sets
	semAtOnce   = 5     // things done by one semop (SEMOPM)
	semUndos    = 10    // counters a process has something to be undone of (SEMUME)
	semUndoSize = 32    // sizeof(struct sem_undo) on arm64 (SEMUSZ)
	semHighest  = 32767 // what a counter may be set to (SEMVMX)
	semAdjMax   = 16384 // adjust on exit max value (SEMAEM)
	semAlloc    = 0o1000
	ipcNoWait   = 0o4000
	semUndoFlag = 0o10000
)

type semaphore struct {
	value uint16
	pid   int32 // who last changed it
}

// semSet is a place for a set: free, or the counters with what is said of them.
type semSet struct {
	mode                 uint16
	seq                  uint16
	key                  int32
	uid, gid, cuid, cgid uint32
	sems                 []semaphore
	otime, ctime         int64
	waiters              []*semWaiter
}

// semDone is one thing done to a counter (struct sembuf).
type semDone struct {
	num   uint16
	by    int16
	flags int16
}

// semWaiter is a thread that waits in semop: for a counter to have what it would take, or to
// be none.
type semWaiter struct {
	p    *Process
	t    *thread
	id   int32
	ops  []semDone
	on   uint16 // the counter it waits on
	none bool   // for it to be none, and otherwise for more
	// It is trying again, and is not counted among those that wait while it does: the kernel
	// takes a thread out of the count as it wakes.
	trying bool
	order  uint64 // which wait of its thread's this is: the thread may wait again, on this set too
}

func (w *semWaiter) waits() bool {
	return !w.p.exited && !w.p.becoming && w.t.state == waiting && w.t.kind == waitSysV && w.t.key == uint64(uint32(w.id)) && w.t.order == w.order
}

// semUndo is what is to be added to a counter when the process that changed it ends. A process
// keeps them newest first, as the kernel does, which is seen where one is forgotten.
type semUndo struct {
	set int
	num uint16
	by  int
}

type sysvSem struct {
	sets   []semSet
	total  int // counters in all (semtot)
	capMni int // allocated semaphore identifier slots (seminfo.semmni, grows by semMniInc)
	capMns int // allocated semaphore pool slots (seminfo.semmns, grows by semMnsInc)
	capMnu int // allocated undo slots (seminfo.semmnu, grows by semMnuInc)
}

// said returns struct semid_ds (72 bytes packed to four), as IPC_STAT and kern.sysv.ipcs.sem
// report it. The four bytes after sem_perm are a truncated kernel pointer, left as zeros.
func (set *semSet) said() []byte {
	d := make([]byte, 72)
	copy(d, le32(set.uid, set.gid, set.cuid, set.cgid, uint32(set.mode)|uint32(set.seq)<<16, uint32(set.key)))
	le.PutUint16(d[28:], uint16(len(set.sems)))
	copy(d[32:], le64(uint64(set.otime)))
	copy(d[44:], le64(uint64(set.ctime)))
	return d
}

// info returns struct seminfo (40 bytes: 10 int32s), matching XNU IPCS_SEM_CONF.
func (s *sysvSem) info() []byte {
	return le32(semMap, uint32(s.capMni), uint32(s.capMns), uint32(s.capMnu), semMost, semAtOnce, semUndos, semUndoSize, semHighest, semAdjMax)
}

// set is the set a number names, and its place, if it names one that is there.
func (s *sysvSem) set(id int32) (*semSet, int) {
	ix := int(id & 0xffff)
	if ix >= len(s.sets) {
		return nil, 0
	}
	set := &s.sets[ix]
	if set.mode&semAlloc == 0 || uint32(set.seq) != uint32(id)>>16&0xffff {
		return nil, 0
	}
	return set, ix
}

func (p *Process) semPermits(set *semSet, want uint16) int64 {
	return p.ipcPermits(set.mode, set.uid, set.gid, set.cuid, set.cgid, want)
}

// waiting says how many wait on a counter, for more or for none.
func (set *semSet) waiting(num uint16, none bool) int {
	n := 0
	for _, w := range set.waiters {
		if w.waits() && !w.trying && w.on == num && w.none == none {
			n++
		}
	}
	return n
}

// sysSemsys is semsys(which, a2, a3, a4, a5) (syscall 251), the legacy SysV semaphore multiplexer
// (0=semctl, 1=semget, 2=semop; EINVAL otherwise), as in XNU bsd/kern/sysv_sem.c.
func sysSemsys(p *Process, a []uint64) int64 {
	if p.noSysV("semsys", a) {
		return -eNOSYS
	}
	i32 := func(v uint64) uint64 { return uint64(int64(int32(v))) }
	switch int32(a[0]) {
	case 0: // semctl(semid, semnum, cmd, arg)
		return sysSemctl(p, []uint64{i32(a[1]), i32(a[2]), i32(a[3]), a[4]})
	case 1: // semget(key, nsems, semflg)
		return sysSemget(p, []uint64{i32(a[1]), i32(a[2]), i32(a[3])})
	case 2: // semop(semid, sops, nsops)
		return sysSemop(p, []uint64{i32(a[1]), a[2], a[3]})
	default:
		return -eINVAL
	}
}

// sysSemget is semget(key, counters, flags): the number of the set a key has, or of one made.
func sysSemget(p *Process, a []uint64) int64 {
	if p.noSysV("semget", a) {
		return -eNOSYS
	}
	s := &p.m.sem
	key, n, flags := int32(a[0]), int32(a[1]), a[2]
	if key != 0 {
		for ix := range s.sets {
			set := &s.sets[ix]
			if set.mode&semAlloc == 0 || set.key != key {
				continue
			}
			if errno := p.semPermits(set, uint16(flags&0o700)); errno != 0 {
				return errno
			}
			switch {
			case n < 0 || len(set.sems) < int(n):
				return -eINVAL
			case flags&ipcCreate != 0 && flags&ipcExcl != 0:
				return -eEXIST
			}
			return int64(set.seq)<<16 | int64(ix)
		}
		if flags&ipcCreate == 0 {
			return -eNOENT
		}
	}
	switch {
	case n <= 0 || n > semMost:
		return -eINVAL
	case int(n) > semMost-s.total: // from the source, not measured
		return -eNOSPC
	}
	if int(n) > s.capMns-s.total {
		need := s.total + int(n)
		s.capMns = min((need/semMnsInc+1)*semMnsInc, semMost)
	}
	ix := slices.IndexFunc(s.sets, func(set semSet) bool { return set.mode&semAlloc == 0 })
	if ix < 0 {
		if s.capMni >= semMost { // from the source, not measured
			return -eNOSPC
		}
		ix = len(s.sets)
		s.capMni = min(s.capMni+semMniInc, semMost)
		s.sets = append(s.sets, make([]semSet, s.capMni-len(s.sets))...)
	}
	set := &s.sets[ix]
	*set = semSet{mode: uint16(flags&0o777) | semAlloc, seq: (set.seq + 1) & 0x7fff, key: key, uid: p.uid, gid: p.gid, cuid: p.uid, cgid: p.gid, sems: make([]semaphore, n), ctime: p.m.clock.wall().Unix()}
	s.total += int(n)
	return int64(set.seq)<<16 | int64(ix)
}

// semForget is semundo_clear: nothing is to be undone any more of a whole set (num below
// nothing), by any process, or of one counter: and of one counter only where the process has
// nothing newer to be undone of another counter of the set, the kernel looking no further
// than that. As measured.
func (m *Machine) semForget(ix, num int) {
	for _, p := range m.procs {
		for i := 0; i < len(p.semUndo); {
			u := p.semUndo[i]
			switch {
			case u.set != ix:
				i++
			case num < 0 || int(u.num) == num:
				p.semUndo = slices.Delete(p.semUndo, i, i+1)
			default:
				i = len(p.semUndo)
			}
		}
	}
}

// sysSemctl is semctl(number, counter, what, value or buffer).
func sysSemctl(p *Process, a []uint64) int64 {
	if p.noSysV("semctl", a) {
		return -eNOSYS
	}
	m := p.m
	set, ix := m.sem.set(int32(a[0]))
	if set == nil {
		return -eINVAL
	}
	const (
		remove  = 0
		change  = 1
		stat    = 2
		getNcnt = 3
		getPid  = 4
		getVal  = 5
		getAll  = 6
		getZcnt = 7
		setVal  = 8
		setAll  = 9
		length  = 72 // struct semid_ds, packed to four bytes
	)
	num, what := int32(a[1]), int32(a[2])
	may := func(want uint16, counter bool) int64 {
		if errno := p.semPermits(set, want); errno != 0 {
			return errno
		}
		if counter && (num < 0 || int(num) >= len(set.sems)) {
			return -eINVAL
		}
		return 0
	}
	switch what {
	case remove:
		if errno := may(ipcControl, false); errno != 0 {
			return errno
		}
		m.sem.total -= len(set.sems)
		waiters := set.waiters
		set.mode, set.sems, set.waiters = 0, nil, nil
		m.semForget(ix, -1)
		for _, w := range waiters { // each finds it gone
			if w.waits() {
				w.t.answer = &result{eIDRM, true}
				w.t.wake()
			}
		}
	case change:
		if errno := may(ipcControl, false); errno != 0 {
			return errno
		}
		d := p.read(a[3], length)
		set.uid, set.gid = le.Uint32(d), le.Uint32(d[4:])
		set.mode = set.mode&^0o777 | le.Uint16(d[16:])&0o777
		set.ctime = m.clock.wall().Unix()
	case stat:
		if errno := may(ipcRead, false); errno != 0 {
			return errno
		}
		p.write(a[3], set.said())
	case getNcnt, getPid, getVal, getZcnt:
		if errno := may(ipcRead, true); errno != 0 {
			return errno
		}
		switch what {
		case getNcnt:
			return int64(set.waiting(uint16(num), false))
		case getZcnt:
			return int64(set.waiting(uint16(num), true))
		case getPid:
			return int64(set.sems[num].pid)
		}
		return int64(set.sems[num].value)
	case getAll:
		if errno := may(ipcRead, false); errno != 0 {
			return errno
		}
		for i, sem := range set.sems { // one at a time, as the kernel does: those before one that cannot be written are
			p.write(a[3]+2*uint64(i), []byte{byte(sem.value), byte(sem.value >> 8)})
		}
	case setVal:
		if errno := may(ipcWrite, true); errno != 0 {
			return errno
		}
		if uint32(a[3]) > semHighest {
			return -eRANGE
		}
		set.sems[num] = semaphore{uint16(a[3]), int32(p.pid)}
		m.semForget(ix, int(num))
		m.semWake(int32(a[0]))
	case setAll:
		if errno := may(ipcWrite, false); errno != 0 {
			return errno
		}
		defer func() { // whether or not all of them could be read
			m.semForget(ix, -1)
			m.semWake(int32(a[0]))
		}()
		for i := range set.sems { // one at a time, as the kernel does, and to whatever is said, with no most
			set.sems[i] = semaphore{le.Uint16(p.read(a[3]+2*uint64(i), 2)), int32(p.pid)}
		}
	default:
		return -eINVAL
	}
	return 0
}

// semTry is one pass of semop over what is to be done: all of it is done, or none and the
// thing that could not be is said (the place in ops), or a counter is named that the set has
// not, where what was done before it stays done, as the kernel leaves it and as measured.
// wake says whether those that wait are to try again.
func (set *semSet) semTry(ops []semDone) (blocked int, errno int64, wake bool) {
	for i, op := range ops {
		if int(op.num) >= len(set.sems) {
			return -1, -eFBIG, false
		}
		sem := &set.sems[op.num]
		switch {
		case op.by < 0 && int(sem.value)+int(op.by) < 0, op.by == 0 && sem.value > 0:
			for _, done := range ops[:i] {
				set.sems[done.num].value -= uint16(done.by)
			}
			return i, 0, false
		case op.by < 0:
			sem.value += uint16(op.by)
			wake = wake || sem.value == 0 && set.waiting(op.num, true) > 0
		case op.by > 0:
			wake = wake || set.waiting(op.num, false) > 0
			sem.value += uint16(op.by) // past 65535 it goes round, as measured
		}
	}
	return -1, 0, wake
}

// semFinish is what follows a pass that did all: what is to be undone is noted, at most ten
// counters a process, and with an eleventh nothing is done after all (EINVAL).
func (p *Process) semFinish(set *semSet, ix int, ops []semDone) int64 {
	before := slices.Clone(p.semUndo)
	for _, op := range ops {
		if op.flags&semUndoFlag == 0 || op.by == 0 {
			continue
		}
		at := slices.IndexFunc(p.semUndo, func(u semUndo) bool { return u.set == ix && u.num == op.num })
		switch {
		case at >= 0:
			if p.semUndo[at].by -= int(op.by); p.semUndo[at].by == 0 {
				p.semUndo = slices.Delete(p.semUndo, at, at+1)
			}
		case len(p.semUndo) == semUndos:
			p.semUndo = before
			for _, done := range ops {
				set.sems[done.num].value -= uint16(done.by)
			}
			return -eINVAL
		default:
			p.semUndo = slices.Insert(p.semUndo, 0, semUndo{ix, op.num, -int(op.by)})
		}
	}
	if len(before) == 0 && len(p.semUndo) > 0 {
		used := 0
		for _, proc := range p.m.procs {
			if len(proc.semUndo) > 0 {
				used++
			}
		}
		if used > p.m.sem.capMnu {
			p.m.sem.capMnu = min(((p.m.sem.capMnu+semMnuInc)/semMnuInc)*semMnuInc, semMost)
		}
	}
	for _, op := range ops {
		set.sems[op.num].pid = int32(p.pid)
	}
	set.otime = p.m.clock.wall().Unix()
	return 0
}

// sysSemop is semop(number, things to do, how many): all of them are done at once, or the
// thread waits until they can be, or is told they cannot (IPC_NOWAIT).
func sysSemop(p *Process, a []uint64) int64 {
	if p.noSysV("semop", a) {
		return -eNOSYS
	}
	m := p.m
	set, ix := m.sem.set(int32(a[0]))
	if set == nil {
		return -eINVAL
	}
	if errno := p.semPermits(set, ipcWrite); errno != 0 {
		return errno
	}
	n := int32(a[2])
	if n < 0 || n > semAtOnce {
		return -e2BIG
	}
	raw := p.read(a[1], 6*uint64(n))
	ops := make([]semDone, n)
	for i := range ops {
		ops[i] = semDone{le.Uint16(raw[6*i:]), int16(le.Uint16(raw[6*i+2:])), int16(le.Uint16(raw[6*i+4:]))}
	}
	blocked, errno, wake := set.semTry(ops)
	switch {
	case errno != 0:
		return errno
	case blocked >= 0 && ops[blocked].flags&ipcNoWait != 0:
		return -eAGAIN
	case blocked >= 0:
		p.wait(waitSysV, uint64(uint32(a[0])), time.Time{}, result{})
		set.waiters = append(set.waiters, &semWaiter{p: p, t: p.current, id: int32(a[0]), ops: ops, on: ops[blocked].num, none: ops[blocked].by == 0, order: p.current.order})
		return 0
	}
	if errno := p.semFinish(set, ix, ops); errno != 0 {
		return errno
	}
	if wake {
		m.semWake(int32(a[0]))
	}
	return 0
}

// semWake has those that wait on a set try again, in the order they came, and again for as
// long as one of them getting through lets another: each gets through, goes on waiting (for
// another counter, it may be), or is told it cannot be done.
func (m *Machine) semWake(id int32) {
	for again := true; again; {
		again = false
		set, ix := m.sem.set(id)
		if set == nil {
			return
		}
		set.waiters = slices.DeleteFunc(set.waiters, func(w *semWaiter) bool { return !w.waits() })
		for _, w := range slices.Clone(set.waiters) {
			if !w.waits() { // one that got through before it has let it go
				continue
			}
			w.trying = true
			blocked, errno, wake := set.semTry(w.ops)
			w.trying = false
			switch {
			case errno == 0 && blocked >= 0 && w.ops[blocked].flags&ipcNoWait == 0:
				w.on, w.none = w.ops[blocked].num, w.ops[blocked].by == 0
				continue
			case errno == 0 && blocked >= 0:
				errno = -eAGAIN
			case errno == 0:
				errno = w.p.semFinish(set, ix, w.ops)
			}
			w.t.answer = &result{}
			if errno != 0 {
				w.t.answer = &result{uint64(-errno), true}
			}
			w.t.wake()
			again = again || wake && errno == 0
		}
	}
}

// semEnds is a process ending, or becoming another program: what it asked to have undone is,
// a counter that has less than is to be taken left with none; all of it, and only then do
// those that wait try again, as measured.
func (p *Process) semEnds() {
	undo := p.semUndo
	p.semUndo = nil
	var ids []int32
	for _, u := range undo {
		set := &p.m.sem.sets[u.set]
		sem := &set.sems[u.num]
		if u.by < 0 && int(sem.value) < -u.by {
			sem.value = 0
		} else {
			sem.value += uint16(u.by)
		}
		if id := int32(set.seq)<<16 | int32(u.set); !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	for _, id := range ids {
		p.m.semWake(id)
	}
}
