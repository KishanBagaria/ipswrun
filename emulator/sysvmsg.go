package emulator

import (
	"slices"
	"time"
)

// System V message queues (msgget, msgsnd, msgrcv, msgctl): queues the machine keeps by a
// number, found by a key, of messages that each have a kind and are taken in the order they
// came, of one kind or of any. A thread waits to put a message where there is no room, and to
// take one where there is none. As the kernel's source has it (bsd/kern/sysv_msg.c) and as
// measured on a Mac; an iPhone's kernel is built without them, and there the calls stop.

// The kernel's limits, as measured.
const (
	msgQueues   = 40   // queues
	msgRoom     = 2048 // bytes a queue holds, as it is made
	msgHeaders  = 40   // messages in all the queues together
	msgSegments = 2048 // pieces of 8 bytes for what the messages hold, in all the queues together
	msgNoError  = 0o10000
	eNOMSG      = 91
)

type queued struct {
	kind int64
	data []byte
}

// msgQueue is a place for a queue: free while it has no room.
type msgQueue struct {
	mode                 uint16
	seq                  uint16
	key                  int32
	uid, gid, cuid, cgid uint32
	messages             []queued
	bytes, room          uint64
	lspid, lrpid         int32
	stime, rtime, ctime  int64
	// The one that waits to put a message having closed the queue to others that would: the
	// first to wait while nobody had. It is closed for as long as that one waits, and no
	// longer, whatever ends its wait.
	owner *msgWaiter
}

func (q *msgQueue) closed() bool { return q.owner != nil && q.owner.waits() }

// msgWaiter is a thread that waits in msgsnd or msgrcv.
type msgWaiter struct {
	p     *Process
	t     *thread
	order uint64
	id    int32
	send  bool
	at    uint64 // where its message is, or is to be put
	size  uint64
	kind  int64
	flags uint64
	// What it sleeps on: the room of all the queues together, or else its queue. And that it
	// has been woken, and is to try again.
	forRoom bool
	woken   bool
}

func (w *msgWaiter) waits() bool {
	return !w.p.exited && !w.p.becoming && w.t.state == waiting && w.t.kind == waitSysV && w.t.key == msgKey(w.id) && w.t.order == w.order
}

func msgKey(id int32) uint64 { return 1<<40 | uint64(uint32(id)) }

type sysvMsg struct {
	queues   [msgQueues]msgQueue
	headers  int // in use
	segments int
	waiters  []*msgWaiter // in the order they came
}

// queue is the queue a number names, if it names one that is there.
func (s *sysvMsg) queue(id int32) *msgQueue {
	ix := int(id & 0xffff)
	if ix >= msgQueues {
		return nil
	}
	q := &s.queues[ix]
	if q.room == 0 || uint32(q.seq) != uint32(id)>>16&0xffff {
		return nil
	}
	return q
}

func (p *Process) msgPermits(q *msgQueue, want uint16) int64 {
	return p.ipcPermits(q.mode, q.uid, q.gid, q.cuid, q.cgid, want)
}

func pieces(size uint64) int { return int((size + 7) / 8) }

// forget takes a message's room back.
func (s *sysvMsg) forget(m queued) {
	s.headers--
	s.segments -= pieces(uint64(len(m.data)))
}

// sysMsgsys is msgsys(which, a2, a3, a4, a5, a6) (syscall 252), the legacy SysV message-queue
// multiplexer (0=msgctl, 1=msgget, 2=msgsnd, 3=msgrcv; EINVAL otherwise), as in XNU bsd/kern/sysv_msg.c.
func sysMsgsys(p *Process, a []uint64) int64 {
	if p.noSysV("msgsys", a) {
		return -eNOSYS
	}
	i32 := func(v uint64) uint64 { return uint64(int64(int32(v))) }
	switch int32(a[0]) {
	case 0: // msgctl(msqid, cmd, buf)
		return sysMsgctl(p, []uint64{i32(a[1]), i32(a[2]), a[3]})
	case 1: // msgget(key, msgflg)
		return sysMsgget(p, []uint64{i32(a[1]), i32(a[2])})
	case 2: // msgsnd(msqid, msgp, msgsz, msgflg)
		return sysMsgsnd(p, []uint64{i32(a[1]), a[2], a[3], i32(a[4])})
	case 3: // msgrcv(msqid, msgp, msgsz, msgtyp, msgflg)
		return sysMsgrcv(p, []uint64{i32(a[1]), a[2], a[3], a[4], i32(a[5])})
	default:
		return -eINVAL
	}
}

// sysMsgget is msgget(key, flags): the number of the queue a key has, or of one made.
func sysMsgget(p *Process, a []uint64) int64 {
	if p.noSysV("msgget", a) {
		return -eNOSYS
	}
	s := &p.m.msg
	key, flags := int32(a[0]), a[1]
	if key != 0 {
		for ix := range s.queues {
			q := &s.queues[ix]
			if q.room == 0 || q.key != key {
				continue
			}
			if flags&ipcCreate != 0 && flags&ipcExcl != 0 {
				return -eEXIST
			}
			if errno := p.msgPermits(q, uint16(flags&0o700)); errno != 0 {
				return errno
			}
			return int64(int32(uint32(q.seq)<<16 | uint32(ix)))
		}
		if flags&ipcCreate == 0 {
			return -eNOENT
		}
	}
	ix := slices.IndexFunc(s.queues[:], func(q msgQueue) bool { return q.room == 0 && !q.closed() }) // one that is still waited on is not taken, as measured
	if ix < 0 {
		return -eNOSPC
	}
	q := &s.queues[ix]
	*q = msgQueue{mode: uint16(flags & 0o777), seq: q.seq + 1, key: key, uid: p.uid, gid: p.gid, cuid: p.uid, cgid: p.gid, room: msgRoom, ctime: p.m.clock.wall().Unix()}
	return int64(int32(uint32(q.seq)<<16 | uint32(ix)))
}

// sysMsgctl is msgctl(number, what, buffer).
func sysMsgctl(p *Process, a []uint64) int64 {
	if p.noSysV("msgctl", a) {
		return -eNOSYS
	}
	s := &p.m.msg
	q := s.queue(int32(a[0]))
	if q == nil {
		return -eINVAL
	}
	const (
		remove = 0
		set    = 1
		stat   = 2
		length = 116 // struct msqid_ds, packed to four bytes
	)
	switch int32(a[1]) {
	case remove:
		if errno := p.msgPermits(q, ipcControl); errno != 0 {
			return errno
		}
		for _, m := range q.messages {
			s.forget(m)
		}
		if len(q.messages) > 0 {
			s.wakeRoom()
		}
		q.messages, q.bytes, q.room = nil, 0, 0
		s.wakeQueue(int32(a[0]))
		p.m.msgRun()
	case set:
		if errno := p.msgPermits(q, ipcControl); errno != 0 {
			return errno
		}
		d := p.read(a[2], length)
		room := le.Uint64(d[48:])
		switch {
		case room > q.room && p.uid != 0: // more room is root's to give
			return -ePERM
		case room == 0:
			return -eINVAL
		}
		q.uid, q.gid = le.Uint32(d), le.Uint32(d[4:])
		q.mode = q.mode&^0o777 | le.Uint16(d[16:])&0o777
		q.room, q.ctime = min(room, msgRoom), p.m.clock.wall().Unix()
	case stat:
		if errno := p.msgPermits(q, ipcRead); errno != 0 {
			return errno
		}
		p.write(a[2], q.said())
	default:
		return -eINVAL
	}
	return 0
}

// said is what is said of a queue (struct msqid_ds, 116 bytes packed to four). After its
// owners and mode come eight bytes of the kernel's own, which a Mac was measured to leave as
// zeros. The mode says besides that the queue is closed for one that waits to put a message.
func (q *msgQueue) said() []byte {
	mode := uint32(q.mode)
	if q.closed() {
		mode |= 0o1000
	}
	d := make([]byte, 116)
	copy(d, le32(q.uid, q.gid, q.cuid, q.cgid, mode|uint32(q.seq)<<16, uint32(q.key)))
	copy(d[32:], le64(q.bytes, uint64(len(q.messages)), q.room))
	copy(d[56:], le32(uint32(q.lspid), uint32(q.lrpid)))
	copy(d[64:], le64(uint64(q.stime)))
	copy(d[76:], le64(uint64(q.rtime)))
	copy(d[88:], le64(uint64(q.ctime)))
	return d
}

// faultedIn runs something that reads or writes a process's memory, and says whether it could
// not: of a thread that waited, whose memory is looked at when its wait is over.
func faultedIn(do func()) (failed bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(fault); !ok {
				panic(r)
			}
			failed = true
		}
	}()
	do()
	return false
}

// writeSome writes what it can of data, a page at a time, and says whether some could not be:
// what comes before memory that is not there is written, as measured.
func (p *Process) writeSome(at uint64, data []byte) (failed bool) {
	for len(data) > 0 && !failed {
		n := min(uint64(len(data)), pageSize-at%pageSize)
		failed = faultedIn(func() { p.write(at, data[:n]) })
		at, data = at+n, data[n:]
	}
	return failed
}

// wakeQueue wakes those that sleep on a queue, and wakeRoom those that wait for room in all
// the queues together: each tries again when msgRun comes to it.
func (s *sysvMsg) wakeQueue(id int32) {
	for _, w := range s.waiters {
		w.woken = w.woken || !w.forRoom && w.id&0xffff == id&0xffff
	}
}

func (s *sysvMsg) wakeRoom() {
	for _, w := range s.waiters {
		w.woken = w.woken || w.forRoom
	}
}

// msgSend is one try of msgsnd, for a thread that has just asked (woken false) or one that
// was woken: done, an error, or no room yet (wait, for is how it then sleeps). As the kernel's
// loop has it: one that waits closes the queue to others if nobody has, and opens it as it
// wakes; a message is not looked at until there is room for it.
func (m *Machine) msgSend(p *Process, w *msgWaiter, woken bool, nowait bool) (errno int64, wait bool) {
	s := &m.msg
	q := &s.queues[w.id&0xffff]
	if woken {
		if q.owner == w {
			q.owner = nil
		}
		if q.room == 0 {
			return -eIDRM, false
		}
	}
	if w.size > q.room {
		return -eINVAL, false
	}
	forRoom := pieces(w.size) > msgSegments-s.segments || s.headers == msgHeaders
	if q.closed() || w.size+q.bytes > q.room || forRoom {
		if !nowait && !q.closed() {
			q.owner = w
		}
		w.forRoom = forRoom
		return 0, true
	}
	// What a message that is not put after all had taken is given back, and those that wait
	// are woken for it.
	var msg queued
	errno = 0
	if faultedIn(func() { msg.kind = int64(le.Uint64(p.read(w.at, 8))) }) {
		errno = -eFAULT
	} else if msg.kind < 1 {
		errno = -eINVAL
	} else if faultedIn(func() { msg.data = slices.Clone(p.read(w.at+8, w.size)) }) {
		errno = -eFAULT
	}
	if errno != 0 {
		s.wakeRoom()
		s.wakeQueue(w.id)
		return errno, false
	}
	q.messages = append(q.messages, msg)
	q.bytes += w.size
	s.headers++
	s.segments += pieces(w.size)
	q.lspid, q.stime = int32(p.pid), m.clock.wall().Unix()
	s.wakeQueue(w.id)
	return 0, false
}

// msgTake is one try of msgrcv: how many bytes were taken, an error, or no message yet (wait).
// Of a kind below nothing it is the first message of that kind or less, in the order they
// came, and not the least of them: as the source has it and as measured.
func (m *Machine) msgTake(p *Process, w *msgWaiter, woken bool) (n int64, wait bool) {
	s := &m.msg
	q := &s.queues[w.id&0xffff]
	if woken && (q.room == 0 || uint32(q.seq) != uint32(w.id)>>16&0xffff) {
		return -eIDRM, false
	}
	ix := slices.IndexFunc(q.messages, func(msg queued) bool { return w.kind == 0 || msg.kind == w.kind || msg.kind <= -w.kind })
	if ix < 0 {
		return 0, true
	}
	msg := q.messages[ix]
	if w.size < uint64(len(msg.data)) && w.flags&msgNoError == 0 {
		return -e2BIG, false // and nobody is woken for it
	}
	// It is out of the queue before it is given: one that cannot be written where it was
	// asked for is lost, as measured.
	q.messages = slices.Delete(q.messages, ix, ix+1)
	q.bytes -= uint64(len(msg.data))
	q.lrpid, q.rtime = int32(p.pid), m.clock.wall().Unix()
	s.forget(msg)
	s.wakeRoom()
	s.wakeQueue(w.id)
	data := msg.data[:min(w.size, uint64(len(msg.data)))]
	if p.writeSome(w.at, le64(uint64(msg.kind))) || p.writeSome(w.at+8, data) {
		return -eFAULT, false
	}
	return int64(len(data)), false
}

func (p *Process) msgWait(w *msgWaiter) {
	p.wait(waitSysV, msgKey(w.id), time.Time{}, result{})
	w.p, w.t, w.order = p, p.current, p.current.order
	p.m.msg.waiters = append(p.m.msg.waiters, w)
}

// sysMsgsnd is msgsnd(number, message, size, flags): the message, a kind and so many bytes, is
// put at the end of the queue, the thread waiting for room unless it asked not to (IPC_NOWAIT).
func sysMsgsnd(p *Process, a []uint64) int64 {
	if p.noSysV("msgsnd", a) {
		return -eNOSYS
	}
	id := int32(a[0])
	if q := p.m.msg.queue(id); q == nil {
		return -eINVAL
	} else if errno := p.msgPermits(q, ipcWrite); errno != 0 {
		return errno
	}
	w := &msgWaiter{p: p, t: p.current, id: id, send: true, at: a[1], size: a[2]}
	nowait := a[3]&ipcNoWait != 0
	errno, wait := p.m.msgSend(p, w, false, nowait)
	switch {
	case wait && nowait:
		return -eAGAIN
	case wait:
		p.msgWait(w)
		return 0
	}
	p.m.msgRun()
	return errno
}

// sysMsgrcv is msgrcv(number, message, room, kind, flags): the first message of the kind asked
// for is taken, the thread waiting for one unless it asked not to. One longer than the room is
// E2BIG and stays, or is cut short if that was asked (MSG_NOERROR).
func sysMsgrcv(p *Process, a []uint64) int64 {
	if p.noSysV("msgrcv", a) {
		return -eNOSYS
	}
	id := int32(a[0])
	if q := p.m.msg.queue(id); q == nil {
		return -eINVAL
	} else if errno := p.msgPermits(q, ipcRead); errno != 0 {
		return errno
	}
	w := &msgWaiter{p: p, t: p.current, id: id, at: a[1], size: a[2], kind: int64(a[3]), flags: a[4]}
	n, wait := p.m.msgTake(p, w, false)
	switch {
	case wait && a[4]&ipcNoWait != 0:
		return -eNOMSG
	case wait:
		p.msgWait(w)
		return 0
	}
	p.m.msgRun()
	return n
}

// msgRun has those that were woken try again, in the order they came to wait, until none is
// left that was: each gets through, is told why it cannot, or sleeps again.
func (m *Machine) msgRun() {
	s := &m.msg
	for {
		s.waiters = slices.DeleteFunc(s.waiters, func(w *msgWaiter) bool { return !w.waits() })
		at := slices.IndexFunc(s.waiters, func(w *msgWaiter) bool { return w.woken })
		if at < 0 {
			return
		}
		w := s.waiters[at]
		w.woken = false
		var n int64
		var wait bool
		if w.send {
			n, wait = m.msgSend(w.p, w, true, false)
		} else {
			n, wait = m.msgTake(w.p, w, true)
		}
		if wait {
			continue
		}
		w.t.answer = &result{x0: uint64(n)}
		if n < 0 {
			w.t.answer = &result{uint64(-n), true}
		}
		w.t.wake()
	}
}
