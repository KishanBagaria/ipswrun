package emulator

import (
	"cmp"
	"maps"
	"slices"
	"time"
)

// libdispatch gets its events from the kernel as kevents, and gets threads to handle them on from
// the work queue. Three kinds of event are emulated: timers, a Mach message arriving at a port
// (see ports.go), and the requests a serial queue (a "workloop") makes for a thread to drain it or
// for a turn at owning it. Each goes to the one work queue kqueue every process has, or to the
// kqueue of one workloop, named by its id.

// kevent is struct kevent_qos_s.
type kevent struct {
	ident          uint64
	filter         int16
	flags          uint16
	qos            uint32
	udata          uint64
	fflags         uint32
	xflags         uint32
	data           int64
	ext            [4]uint64
	pipeGeneration uint64 // private EV_CLEAR state for workqueue pipe watches

	// Private state of a note a kqueue of the work queue's or a workloop's keeps as the event that
	// registered it (users, timers, ports, processes): it is disabled while its flags have
	// EV_DISABLE.
	deferred bool   // it is kept, disabled, only until it is enabled (see takenAwayLater)
	pending  uint32 // what happened while it was disabled, told once it is enabled: a trigger, a timer's firing, a process's notes
	armed    uint64 // of a port's: when it was added or last enabled, on the arrival clock (see watched)
}

const (
	keventSize = 72

	filterRead     = -1
	filterExcept   = -15
	noteOOB        = 2
	filterAIO      = -3
	filterLIO      = -19
	filterVnode    = -4 // a file's changes (see kqvnode.go)
	filterFS       = -9 // the file systems themselves: mounts, unmounts, a volume low on room
	filterWrite    = -2
	filterProc     = -5
	filterSignal   = -6
	filterTimer    = -7
	filterMachport = -8
	filterUser     = -10
	filterMemory   = -14 // memory pressure: never happens here
	filterWorkloop = -17

	evAdd      = 0x1
	evDelete   = 0x2
	evEnable   = 0x4
	evDisable  = 0x8
	evOneshot  = 0x10
	evClear    = 0x20
	evReceipt  = 0x40  // answer the change at once, as an event with EV_ERROR set
	evDispatch = 0x80  // disabled once it has happened, until enabled again
	evSpecific = 0x100 // the note is the one with this udata (EV_UDATA_SPECIFIC); with evDispatch, libdispatch's kind of note
	evVanished = 0x200 // asked for: to be told if what is watched goes away. In an event: it did
	evError    = 0x4000
	evEOF      = 0x8000 // in an event: the other end has gone

	noteLowWater = 0x1 // of a read or write filter: its data is how much there has to be

	// Units and clocks of a timer.
	noteSeconds  = 0x1
	noteUseconds = 0x2
	noteNseconds = 0x4
	noteAbsolute = 0x8
	noteMachTime = 0x100

	noteTrigger = 0x01000000 // makes a user event happen

	// What a workloop event asks for.
	noteThreadRequest = 0x1
	noteSyncWait      = 0x4
	noteSyncWake      = 0x8
	noteEndOwnership  = 0x20
	noteDiscoverOwner = 0x80
	noteIgnoreStale   = 0x100

	keventFlagImmediate   = 0x1  // KEVENT_FLAG_IMMEDIATE: do not block
	keventFlagErrorEvents = 0x2  // KEVENT_FLAG_ERROR_EVENTS: output only change errors/receipts
	keventWorkq           = 0x20 // KEVENT_FLAG_WORKQ: the changes are for the work queue's kqueue
)

func (p *Process) readKevents(addr, n uint64) []kevent {
	out := make([]kevent, min(n, 64))
	all := p.read(addr, uint64(len(out))*keventSize)
	for i := range out {
		b := all[i*keventSize:]
		out[i] = kevent{ident: le.Uint64(b), filter: int16(le.Uint16(b[8:])), flags: le.Uint16(b[10:]), qos: le.Uint32(b[12:]),
			udata: le.Uint64(b[16:]), fflags: le.Uint32(b[24:]), xflags: le.Uint32(b[28:]), data: int64(le.Uint64(b[32:])),
			ext: [4]uint64{le.Uint64(b[40:]), le.Uint64(b[48:]), le.Uint64(b[56:]), le.Uint64(b[64:])}}
	}
	return out
}

func (p *Process) writeKevents(addr uint64, events []kevent) {
	b := make([]byte, 0, len(events)*keventSize)
	for _, event := range events {
		b = append(b, event.bytes()...)
	}
	p.write(addr, b)
}

func (k kevent) bytes() []byte {
	b := le64(k.ident, 0, k.udata, 0, uint64(k.data), k.ext[0], k.ext[1], k.ext[2], k.ext[3])
	le.PutUint16(b[8:], uint16(k.filter))
	le.PutUint16(b[10:], k.flags)
	le.PutUint32(b[12:], k.qos)
	le.PutUint32(b[24:], k.fflags)
	le.PutUint32(b[28:], k.xflags)
	return b
}

// kqueue is the work queue's kqueue (id 0) or a workloop's.
type kqueue struct {
	id      uint64
	timers  map[uint64]*timer
	users   map[uint64]kevent          // events that happen when the guest says so
	signals map[watchKey]*signalWatch  // the signals it is to be told of, by number and udata
	ports   map[watchKey]kevent        // the ports and sets it watches (see ports.go)
	pipes   map[pipeWatch]kevent       // the ends of pipes it watches, to read or to write (see pipes.go)
	kqs     map[pipeWatch]kevent       // user kqueue descriptors watched for readability (EVFILT_READ)
	fs      *userKqueue                // EVFILT_FS shares descriptor-queue knote semantics
	vnodes  map[pipeWatch]*vnodeSource // the files it watches for their changes (see kqvnode.go)
	procs   map[watchKey]kevent        // the processes it is to be told the end of, by pid (see spawn.go)
	errors  []kevent                   // changes that were refused, to be answered with the next events asked for
	ready   []kevent                   // events that happened and have not been handed to a thread yet

	// Of a workloop: its request for a thread while that waits to be answered, the thread that
	// answered the last one, and the threads' registrations to wait for their turn, by the
	// port they are named with: true once the turn is given, which may be before it is asked for.
	request  *kevent
	servicer *thread
	woken    map[uint64]bool
	// The thread that has taken the workloop's work on itself without being started for it, as
	// the queue's state says when an event asks the kernel to look: no thread is started for
	// the workloop while one has.
	owner *thread
	made  bool // by name, with kqueue_workloop_ctl, and not by the first event asked of it

	// Of the process's own kqueue: the thread handling the events of each class of service, the
	// event manager's among them. The kernel has a request for a thread for each, which one
	// thread answers at a time (xnu's kqwq_request, one per QoS bucket): libdispatch takes it
	// that no two threads manage its events at once.
	buckets map[uint64]*thread
}

// kqBucket is the class of service a delivery of events of the process's kqueue at priority is
// handled in: the event manager's, or the class the priority names (the default where none).
func kqBucket(priority uint64) uint64 {
	if priority&priorityEventManager != 0 {
		return 7
	}
	return workerFlags(priority) & 0xF
}

// released lets go of a thread that was serving the queue, once it returns or ends.
func (q *kqueue) released(t *thread) {
	if q.servicer == t {
		q.servicer = nil
	}
	for b, s := range q.buckets {
		if s == t {
			delete(q.buckets, b)
		}
	}
}

// idle is whether a kqueue holds nothing: no event to watch for, none that has happened or was
// refused, and no thread asked for or given.
func (q *kqueue) idle() bool {
	return (q.fs == nil || len(q.fs.notes) == 0) && len(q.timers)+len(q.users)+len(q.signals)+len(q.ports)+len(q.pipes)+len(q.kqs)+len(q.vnodes)+len(q.procs)+len(q.errors)+len(q.ready)+len(q.woken) == 0 && q.request == nil && q.servicer == nil && q.owner == nil
}

type timer struct {
	event    kevent
	deadline time.Time
	armed    bool
}

type signalWatch struct {
	event    kevent
	count    int64
	disabled bool
	deferred bool // it was taken away while disabled, and goes when it is enabled (see takenAwayLater)
}

// dispatched is the flags of libdispatch's kind of note: disabled as its event is given out, and
// known by its udata.
const dispatched = evDispatch | evSpecific

// takenAwayLater reports whether a note that is disabled is not taken away by this change but
// kept until it is enabled, as a Mac's kernel keeps one of libdispatch's kind whose event may be
// in a thread's hands (xnu's kevent_register, KN_DEFERDELETE; measured on macOS 27.2.1 of a
// signal's note on a kqueue of a program's own, tests/kernel/io/kqlater.c): the change is
// answered EINPROGRESS, as often as it is made; nothing more happens to the note; and enabling
// it gives one last event, that it is taken away (lastEvent), with which it goes. Taken away
// and enabled at once, it goes at once. One that was to happen once is kept the same way from
// the moment its event is given out, taken away or not.
func takenAwayLater(note, change kevent, disabled bool) bool {
	return disabled && note.flags&dispatched == dispatched && change.flags&evEnable == 0
}

// lastEvent is the event a note kept by takenAwayLater gives as it goes.
func lastEvent(note kevent) kevent {
	note.flags, note.fflags, note.data = evDelete|evOneshot|dispatched, 0, 0
	note.deferred, note.pending = false, 0
	return note
}

// handedOut is what becomes of a note kept as the event that registered it once an event of it
// is given out, as xnu's knote_process has it: one that happens once goes (false), or, of
// libdispatch's kind, is kept disabled until it is enabled (see takenAwayLater); one with
// EV_DISPATCH is disabled.
func handedOut(note *kevent) bool {
	switch {
	case note.flags&evOneshot != 0 && note.flags&dispatched == dispatched:
		note.flags |= evDisable
		note.deferred = true
	case note.flags&evOneshot != 0:
		return false
	case note.flags&evDispatch != 0:
		note.flags |= evDisable
	}
	return true
}

// refuse answers a change with an error: the change as it was asked, with EV_ERROR and the error.
func (q *kqueue) refuse(c kevent, errno int64) {
	c.flags, c.data = c.flags|evError, errno
	q.errors = append(q.errors, c)
}

// queued reports whether an event of a note is ready and not yet handed out; of a filter whose
// notes are known by their ident alone (anyUdata), of any udata.
func (q *kqueue) queued(filter int16, ident, udata uint64, anyUdata bool) bool {
	return slices.ContainsFunc(q.ready, func(e kevent) bool {
		return e.filter == filter && e.ident == ident && (anyUdata || e.udata == udata)
	})
}

// takeReady takes a note's events that are ready and not yet handed out off the queue, as xnu's
// knote_dequeue does when a note is taken away (knote_drop) or disabled: what a note's event
// names (its udata) a process may free once the note is gone, as libdispatch frees a cancelled
// source's. It returns the events it took, for what a disabled note is to tell once enabled.
func (q *kqueue) takeReady(filter int16, ident, udata uint64, anyUdata bool) []kevent {
	var taken []kevent
	q.ready = slices.DeleteFunc(q.ready, func(e kevent) bool {
		if e.filter == filter && e.ident == ident && (anyUdata || e.udata == udata) {
			taken = append(taken, e)
			return true
		}
		return false
	})
	return taken
}

// absent answers a change to a note that is not there and that the change does not add (xnu's
// kevent_register): ENOENT, unless on a workloop the change both adds and takes it away, which
// is a delete that does not mind. A note that happened once and went as its event was made
// ready is still there for a delete until the event is handed out, as a Mac's kernel drops it
// only then: the delete takes the event, and is answered 0. Of a filter whose notes are known by
// their ident alone (anyUdata), an event of any udata is the note's.
func (q *kqueue) absent(c kevent, anyUdata bool) {
	switch {
	case c.flags&evDelete != 0 && len(q.takeReady(c.filter, c.ident, c.udata, anyUdata)) > 0:
	case c.flags&evDelete == 0 && q.queued(c.filter, c.ident, c.udata, anyUdata):
	case c.flags&(evAdd|evDelete) == evAdd|evDelete && q.id != 0:
	default:
		q.refuse(c, eNOENT)
	}
}

// settled answers a change that every filter whose notes are kept as their events answers
// alike, and reports whether the change was one: a delete of a note kept by takenAwayLater
// (EINPROGRESS); any other delete, which takes the note and its ready events away; a change to
// a note that is not there and that the change does not add (see absent); and a change to a note
// kept by takenAwayLater, which only enabling it moves (lastEvent). note is the note, nil if
// there is none, and drop takes it away; the change is of a note of c.filter, known by its ident
// alone if anyUdata.
func (q *kqueue) settled(note *kevent, c kevent, anyUdata bool, drop func()) bool {
	switch {
	case note != nil && c.flags&evDelete != 0 && takenAwayLater(*note, c, note.flags&evDisable != 0 && !q.queued(c.filter, c.ident, c.udata, anyUdata)):
		note.deferred = true
		q.refuse(c, eINPROGRESS)
	case note != nil && c.flags&evDelete != 0:
		drop()
		q.takeReady(c.filter, c.ident, c.udata, anyUdata)
	case note == nil && (c.flags&evDelete != 0 || c.flags&evAdd == 0):
		q.absent(c, anyUdata)
	case note != nil && note.deferred:
		if c.flags&evEnable != 0 {
			q.ready = append(q.ready, lastEvent(*note))
			drop()
		}
	default:
		return false
	}
	return true
}

// settledIn is settled of a note kept in a map of notes by key.
func settledIn[K comparable](q *kqueue, notes map[K]kevent, key K, c kevent, anyUdata bool) bool {
	w, ok := notes[key]
	if !ok {
		return q.settled(nil, c, anyUdata, nil)
	}
	kept := true
	if !q.settled(&w, c, anyUdata, func() { delete(notes, key); kept = false }) {
		return false
	}
	if kept {
		notes[key] = w
	}
	return true
}

// vanishedEvent is the event a note gives that asked to be told when what it watches is gone
// (EV_VANISHED), of a file's note whose descriptor was closed (see vnodeClosed).
func vanishedEvent(note kevent) kevent {
	note.flags, note.fflags, note.data = evVanished|evOneshot|dispatched, 0, 0
	return note
}

func (p *Process) kqueue(id uint64) *kqueue {
	q := p.kqueues[id]
	if q == nil {
		q = &kqueue{id: id, timers: map[uint64]*timer{}, users: map[uint64]kevent{}, signals: map[watchKey]*signalWatch{}, ports: map[watchKey]kevent{}, pipes: map[pipeWatch]kevent{}, kqs: map[pipeWatch]kevent{}, procs: map[watchKey]kevent{}, woken: map[uint64]bool{}}
		p.kqueues[id] = q
	}
	return q
}

// sysKeventQos serves both the work queue's kqueue (fd == -1 with KEVENT_FLAG_WORKQ) and user
// kqueue descriptors (72-byte kevent_qos_s structs), as measured on macOS 27.2.1.
func sysKeventQos(p *Process, a []uint64) int64 {
	if int32(a[0]) == -1 && a[7]&keventWorkq != 0 {
		return p.kevents(p.kqueue(0), a)
	}
	if a[7]&^(keventFlagImmediate|keventFlagErrorEvents) != 0 {
		p.unimplemented("kevent_qos with flags", a)
		return -eNOSYS
	}
	if a[5] != 0 || a[6] != 0 && p.u64(a[6]) != 0 {
		p.unimplemented("kevent_qos with data_out buffer on a user kqueue", a)
		return -eNOSYS
	}
	return p.userKevent(a, keventSize, 0, a[7])
}

// sysKqueueWorkloopCtl is kqueue_workloop_ctl(command, options, parameters, their size): a
// workloop made by name with how its thread is to be scheduled, or destroyed, as a program
// that plays sound makes one for each of its queues. It is as the kernel's own source has it
// (xnu's kqueue_workloop_ctl_internal) and as macOS 27.2.1 was measured to do each thing
// (tests/kernel/mach/workloops.c). The parameters say their own size, and what they do not reach is
// nothing. A name is not 0 or all ones. One is made with at least one of a priority from 1 to
// 63, a policy that is 1, 2 or 4, and a share of a processor from 1 to 100 hundredths over up
// to 0xffffff thousandths of a second; a workloop that is there, made so or by an event asked
// of it, is EEXIST. Destroying one made so gives it up, and it is gone when it holds nothing;
// one that is not there is ENOENT, and one that an event made, or that was given up already
// and still holds events, EINVAL. A command that is neither is 0. Threads have no priorities
// here, so how it is scheduled is taken and not used.
func sysKqueueWorkloopCtl(p *Process, a []uint64) int64 {
	const create, destroy = 1, 2
	var params [32]byte // its size, what it has, its name, a priority, a policy, a share and the time it is over
	size := a[3]
	if size < 4 {
		return -eINVAL
	}
	copy(params[:], p.read(a[2], min(size, uint64(len(params))))) // a fault here is EFAULT
	if uint64(le.Uint32(params[:])) != size {
		return -eINVAL
	}
	if a[0] != create && a[0] != destroy {
		return 0
	}
	flags, id := le.Uint32(params[4:]), le.Uint64(params[8:])
	priority, policy, share, over := int32(le.Uint32(params[16:])), le.Uint32(params[20:]), int32(le.Uint32(params[24:])), int32(le.Uint32(params[28:]))
	// A workloop is there while it was made by name and not given up, or holds anything.
	q := p.kqueues[id]
	there := q != nil && (q.made || !q.idle() || slices.ContainsFunc(p.threads, func(t *thread) bool { return t.serving == q }))
	const hasPriority, hasPolicy, hasShare = 1, 2, 4
	switch {
	case a[0] == create && (flags == 0 || flags&^(hasPriority|hasPolicy|hasShare) != 0):
		return -eINVAL
	case a[0] == create && flags&hasPriority != 0 && (priority < 1 || priority > 63):
		return -eINVAL
	case a[0] == create && flags&hasPolicy != 0 && policy != 1 && policy != 2 && policy != 4:
		return -eINVAL
	case a[0] == create && flags&hasShare != 0 && (share < 1 || share > 100 || over < 1 || over > 0xffffff):
		return -eINVAL
	case id == 0 || id == ^uint64(0):
		return -eINVAL
	case a[0] == create && there:
		return -eEXIST
	case a[0] == create:
		p.kqueue(id).made = true
	case !there:
		return -eNOENT
	case !q.made:
		return -eINVAL
	default:
		q.made = false
	}
	return 0
}

func sysKeventID(p *Process, a []uint64) int64 { return p.kevents(p.kqueue(a[0]), a) }

// kevents applies the changes at a[1], then gives the caller what is ready, if it asked.
func (p *Process) kevents(q *kqueue, a []uint64) int64 {
	p.change(q, p.readKevents(a[1], a[2]))
	if len(q.errors) > 0 { // what was refused of the changes, where there is room to say so
		refused := q.errors
		q.errors = nil
		if n := min(len(refused), int(int32(a[4]))); a[3] != 0 && n > 0 {
			p.writeKevents(a[3], refused[:n])
			return int64(n)
		}
	}
	// A call that asked only for what was refused of its changes (KEVENT_FLAG_ERROR_EVENTS) is
	// given nothing that is ready: xnu's kevent_args_requesting_events, from the source and
	// not measured of a workloop, as it is measured of a kqueue.
	if p.current.state != runnable || a[3] == 0 || int32(a[4]) <= 0 || q.servicer != p.current || a[7]&keventFlagErrorEvents != 0 {
		return 0
	}
	n := min(len(q.ready), int(int32(a[4])))
	p.writeKevents(a[3], q.ready[:n])
	q.ready = q.ready[n:]
	return int64(n)
}

func (p *Process) change(q *kqueue, changes []kevent) {
	for _, c := range changes {
		p.noteInts("  kevent on %#x: filter %#x ident %#x flags %#x qos %#x fflags %#x data %#x", q.id, uint64(uint16(c.filter)), c.ident, uint64(c.flags), uint64(c.qos), uint64(c.fflags), uint64(c.data)) // the filter in its 16 bits: a note keeps no sign
		if c.flags&evVanished != 0 && c.flags&(evAdd|dispatched) != evAdd|dispatched {
			// To be told that what is watched goes is asked only as libdispatch adds a note, of
			// any filter (xnu's kevent_register, and measured, tests/kernel/io/kqvanish.c).
			q.refuse(c, eINVAL)
			continue
		}
		if c.flags&evDisable != 0 { // disabling overrules enabling (xnu's kevent_register)
			c.flags &^= evEnable
		}
		switch c.filter {
		case filterTimer:
			p.changeTimer(q, c)
		case filterWorkloop:
			p.changeWorkloop(q, c)
		case filterUser:
			p.changeUser(q, c)
		case filterSignal:
			p.changeSignal(q, c)
		case filterMachport:
			p.changeMachport(q, c)
		case filterRead, filterWrite, filterSock:
			switch p.fds[c.ident].(type) {
			case *fseWatcher, *fseDeviceFD:
				p.unimplemented("kevent of /dev/fsevents or a watcher of the files' changes", nil)
			}
			if !p.changePipe(q, c) && !p.changeKQ(q, c) {
				switch {
				case c.flags&evAdd == 0:
					// Missing watch on EV_DELETE/EV_ENABLE/EV_DISABLE (e.g. dispatch_source
					// cleanup after close(fd)): report ENOENT when EV_RECEIPT is set, matching
					// changeVnode and XNU kevent_register.
					if c.flags&evReceipt != 0 {
						q.refuse(c, eNOENT)
					}
				case p.fds[c.ident] == nil:
					q.refuse(c, eBADF)
				default:
					p.ignored[int(c.filter)]++
				}
			}
		case filterProc:
			p.changeProc(q, c)
		case filterVnode:
			p.changeVnode(q, c)
		case filterMemory:
		case filterFS:
			if q.fs == nil {
				q.fs = &userKqueue{}
			}
			if err := p.registerNote(q.fs, c); err != 0 {
				q.refuse(c, -err)
			}
		default:
			p.ignored[int(c.filter)]++
		}
	}
}

// changeUser changes a note of an event the program makes happen itself (EVFILT_USER). A trigger
// that comes while it is disabled is told once it is enabled.
//
// limit(diverge): on a workloop or the work queue's kqueue, a user event without EV_CLEAR is told once per trigger, where xnu's filt_user goes on telling it until it is cleared (from the source, not measured).
func (p *Process) changeUser(q *kqueue, c kevent) {
	if settledIn(q, q.users, c.ident, c, true) {
		return
	}
	w, ok := q.users[c.ident]
	switch {
	case !ok:
		w = c
	case c.flags&evAdd != 0:
		pending := w.pending
		if c.flags&(evEnable|evDisable) == 0 {
			c.flags |= w.flags & evDisable
		}
		w = c
		w.pending = pending
	}
	switch {
	case c.flags&evEnable != 0:
		w.flags &^= evDisable
	case c.flags&evDisable != 0:
		w.flags |= evDisable
	}
	if c.flags&evDisable != 0 && len(q.takeReady(filterUser, c.ident, 0, true)) > 0 {
		w.pending |= noteTrigger // to be told again once enabled (xnu's knote_disable)
	}
	if c.fflags&noteTrigger != 0 {
		w.pending |= noteTrigger
	}
	if w.flags&evDisable == 0 && w.pending != 0 && !q.queued(filterUser, c.ident, 0, true) {
		event := w
		event.pending = 0
		q.ready = append(q.ready, event)
		w.pending = 0
		if !handedOut(&w) {
			delete(q.users, c.ident)
			return
		}
	}
	q.users[c.ident] = w
}

// changeTimer changes a timer's note. One that is disabled when it is due fires once it is
// enabled.
func (p *Process) changeTimer(q *kqueue, c kevent) {
	t := q.timers[c.ident]
	var note *kevent
	if t != nil {
		note = &t.event
	}
	if q.settled(note, c, true, func() { delete(q.timers, c.ident) }) {
		return
	}
	switch {
	case t == nil || c.flags&evAdd != 0:
		if t != nil && c.flags&(evEnable|evDisable) == 0 {
			c.flags |= t.event.flags & evDisable
		}
		if c.flags&evDisable != 0 {
			q.takeReady(filterTimer, c.ident, 0, true) // set again, and disabled: what it fired for before is not told
		}
		q.timers[c.ident] = &timer{event: c, deadline: p.timerDeadline(c), armed: true}
	case c.flags&evEnable != 0:
		t.event.flags &^= evDisable
	case c.flags&evDisable != 0:
		t.event.flags |= evDisable
		for _, e := range q.takeReady(filterTimer, c.ident, 0, true) {
			t.event.pending += uint32(e.data) // it fired, which is told once it is enabled (xnu's knote_disable)
		}
	}
}

// timerDeadline is when a timer is due, from its data in the unit and on the clock its flags name.
func (p *Process) timerDeadline(c kevent) time.Time {
	if c.fflags&noteAbsolute == 0 {
		return p.m.clock.now().Add(timerDuration(c))
	}
	if c.fflags&noteMachTime != 0 {
		return p.m.clock.boot.Add(ticksToDuration(c.data))
	}
	return p.m.clock.fromWall(time.Unix(0, int64(timerDuration(c)))) // the time of day
}

func (p *Process) changeWorkloop(q *kqueue, c kevent) {
	const eSTALE = 70
	// What the kernel's source refuses before it looks at the queue's state (not measured): the
	// owner looked for by an event that takes a registration away, a request for a thread
	// that is not named for the workloop, and a wait or a wake that is.
	sync := c.fflags&noteThreadRequest == 0 && c.fflags&(noteSyncWake|noteSyncWait) != 0
	switch {
	case c.fflags&noteDiscoverOwner != 0 && c.flags&evDelete != 0,
		c.fflags&noteThreadRequest != 0 && c.ident != q.id,
		sync && c.ident == q.id:
		q.refuse(c, eINVAL)
		return
	}
	// A registration to wait that there is not, taken away, is refused before anything else is
	// looked at, unless the change would also add it (measured, tests/kernel/io/wlsync.c).
	// libdispatch's drainer takes away the registration of the thread it gives the workloop to,
	// which may not have made it yet.
	// limit(unmeasured): a change that neither adds nor takes away a registration that is not there (EV_ENABLE alone) is taken as before; xnu's kevent_register refuses it with ENOENT
	if _, registered := q.woken[c.ident]; sync && c.flags&evDelete != 0 && c.flags&evAdd == 0 && !registered {
		q.refuse(c, eNOENT)
		return
	}
	stale := p.stale(c)
	p.own(q, c)
	if stale {
		// The queue is no longer in the state the event was made in: nothing is asked for,
		// taken away, waited for or woken by it. The caller is told so, with the state as it
		// now is, unless the event says not to.
		p.note("  the workloop's state has changed since: nothing done")
		if c.fflags&noteIgnoreStale == 0 {
			c.ext[3] = p.u64(c.ext[1])
			q.refuse(c, eSTALE)
		}
		return
	}
	switch {
	case c.fflags&noteThreadRequest != 0 && c.flags&evDelete != 0:
		q.request = nil
	case c.fflags&noteThreadRequest != 0:
		request := c
		q.request = &request
	case sync && c.flags&evDelete != 0:
		// A thread's registration to wait taken away, as the thread that was woken does once
		// it has the workloop: one still waiting on it and not woken is woken (the source's
		// filt_wlupdate, of a drop), and nothing is left of it.
		delete(q.woken, c.ident)
		p.wakeWorkloop(q, c.ident)
	case c.fflags&noteSyncWake != 0:
		// The thread given the workloop may not have asked for it yet, and one that has may
		// ask again: the registration stays woken until it is taken away.
		q.woken[c.ident] = true
		p.wakeWorkloop(q, c.ident)
	case c.fflags&noteSyncWait != 0:
		if !q.woken[c.ident] {
			q.woken[c.ident] = false
			p.wait(waitWorkloop, q.id, time.Time{}, result{})
		}
	}
}

// wakeWorkloop wakes the thread that waits for its turn on a workloop, by the port it is named
// with, if it does.
func (p *Process) wakeWorkloop(q *kqueue, ident uint64) {
	for _, t := range p.waiters(waitWorkloop, q.id) {
		if uint64(t.port) == ident {
			t.wake()
		}
	}
}

// own keeps who owns a workloop, as the kernel's source has it (filt_wlupdate in
// bsd/kern/kern_event.c; not measured, a kernel's record of it being out of a program's sight).
// An event that is not out of date and asks for the owner to be found names it in the low half
// of the queue's state, less two bits that are flags: no name leaves the owner as it was. An
// event that ends ownership ends the calling thread's, out of date or not. The thread that
// serves the workloop is not also its owner.
func (p *Process) own(q *kqueue, c kevent) {
	owner := q.owner
	if addr := c.ext[1]; addr != 0 && !p.stale(c) && c.fflags&noteDiscoverOwner != 0 {
		if name := uint32(p.u64(addr)) &^ 3; name != 0 {
			at := slices.IndexFunc(p.threads, func(t *thread) bool { return t.state != dead && t.port|3 == name|3 })
			if at < 0 {
				p.unimplemented("a workloop whose state names an owner that is no thread of the process (EOWNERDEAD, by the source)", []uint64{q.id, uint64(name)})
				return
			}
			owner = p.threads[at]
		}
	}
	if c.fflags&noteEndOwnership != 0 && owner == p.current {
		owner = nil
	}
	if owner != nil && owner == q.servicer {
		owner = nil
	}
	if owner != q.owner {
		if owner == nil {
			p.note("  the workloop %#x has no owner now", q.id)
		} else {
			p.note("  the workloop %#x is owned by thread %d", q.id, owner.id)
		}
		q.owner = owner
	}
}

// stale reports whether a workloop event is out of date. Such an event may say where the state
// of its queue is, and what it was, under a mask, when the event was made: the kernel acts on
// the event only if it still is.
func (p *Process) stale(c kevent) bool {
	addr, mask, value := c.ext[1], c.ext[2], c.ext[3]
	return addr != 0 && p.u64(addr)&mask != value&mask
}

func (p *Process) changeSignal(q *kqueue, c kevent) {
	key := watchKey{c.ident, c.udata}
	s := q.signals[key]
	pullReady := func(w *signalWatch) {
		for _, e := range q.takeReady(filterSignal, c.ident, c.udata, false) {
			w.count += e.data
		}
	}
	waiting := q.queued(filterSignal, c.ident, c.udata, false)
	switch {
	case s != nil && c.flags&evDelete != 0 && !waiting && takenAwayLater(s.event, c, s.disabled):
		// Its event is in a thread's hands, or it was disabled: it stays until enabled.
		s.deferred = true
		q.refuse(c, eINPROGRESS)
	case s == nil && (c.flags&evDelete != 0 || c.flags&evAdd == 0):
		q.absent(c, false)
	case c.flags&evDelete != 0:
		delete(q.signals, key)
		q.takeReady(filterSignal, c.ident, c.udata, false)
	case s != nil && s.deferred:
		if c.flags&evEnable != 0 {
			q.ready = append(q.ready, lastEvent(s.event))
			delete(q.signals, key)
		}
	case c.flags&evAdd != 0:
		if s == nil {
			s = &signalWatch{disabled: c.flags&evDisable != 0}
			q.signals[key] = s
		} else {
			if c.flags&evEnable != 0 {
				s.disabled = false
			} else if c.flags&evDisable != 0 {
				s.disabled = true
				pullReady(s)
			}
		}
		s.event = c
		s.event.flags |= evClear
		if !s.disabled && s.count > 0 {
			q.deliverSignal(key, s)
		}
	case s != nil && c.flags&evEnable != 0:
		s.disabled = false
		if s.count > 0 {
			q.deliverSignal(key, s)
		}
	case s != nil && c.flags&evDisable != 0:
		s.disabled = true
		pullReady(s)
	}
}

func (q *kqueue) deliverSignal(key watchKey, s *signalWatch) {
	if s.count <= 0 {
		return
	}
	for i := range q.ready {
		if q.ready[i].filter == filterSignal && q.ready[i].ident == key.ident && q.ready[i].udata == key.udata {
			q.ready[i].data += s.count
			s.count = 0
			return
		}
	}
	if s.disabled || s.deferred {
		return
	}
	event := s.event
	event.flags &^= evAdd | evEnable
	event.data = s.count
	s.count = 0
	q.ready = append(q.ready, event)
	switch {
	case s.event.flags&evOneshot != 0 && s.event.flags&dispatched == dispatched:
		s.disabled, s.deferred = true, true // kept until its event is answered (see takenAwayLater)
	case s.event.flags&evOneshot != 0:
		delete(q.signals, key)
	case s.event.flags&evDispatch != 0:
		s.disabled = true
	}
}

// signalled tells every kqueue of the process (both libdispatch's and user kqueues) that watches
// for a signal that it was sent, and reports whether any does.
func (p *Process) signalled(number uint64) bool {
	told := false
	p.stir() // the events are left with its queues
	for _, q := range p.kqueues {
		keys := slices.SortedFunc(maps.Keys(q.signals), func(a, b watchKey) int {
			return cmp.Or(cmp.Compare(a.ident, b.ident), cmp.Compare(a.udata, b.udata))
		})
		for _, key := range keys {
			if key.ident != number {
				continue
			}
			s := q.signals[key]
			s.count++
			q.deliverSignal(key, s)
			told = true
		}
	}
	userTold := false
	for _, f := range p.fds {
		uq, ok := f.(*userKqueue)
		if !ok {
			continue
		}
		for _, n := range uq.notes {
			if n.event.filter == filterSignal && n.event.ident == number {
				n.signals++
				told = true
				userTold = true
			}
		}
	}
	if userTold {
		p.serveKevents()
	}
	return told
}

// serve starts work queue threads for the kqueues that have something for one, and reports when
// the next timer is due (zero: none is armed).
func (p *Process) serve(now time.Time) (next time.Time) {
	if !p.m.multiCore() {
		p.cpuLook() // a computing thread may not have made a call
	}
	p.servePending()
	// A process nothing has touched since it was last served (see stir) has the queues and the
	// timers it had then, so they are not looked for again; and of its queues only those are
	// looked at that time, or the state of a descriptor, a file or another queue, can make
	// ready. Whatever else leaves a queue of its an event, or a port of its a message, stirs it.
	still := p.still
	p.still = true
	timers := p.fireTimers(now, still)
	still = still && p.still // a timer of its own that fired left a message, which stirs it
	p.still = true           // unless serving it stirs it, which the next serving then sees
	next = earlier(earlier(timers, p.serveKevents()), p.ringTimer(now))
	queues := p.lively
	if !still {
		if len(p.served) != len(p.kqueues) { // a queue is never taken away, nor another put by its id
			p.served = p.served[:0]
			for _, id := range slices.Sorted(maps.Keys(p.kqueues)) {
				p.served = append(p.served, p.kqueues[id])
			}
		}
		queues = p.served
		defer func() { // what of them time alone, or a descriptor's or a file's state, can make ready
			p.lively = p.lively[:0]
			for _, q := range p.served {
				if len(q.timers) != 0 || len(q.pipes) != 0 || len(q.kqs) != 0 || len(q.vnodes) != 0 {
					p.lively = append(p.lively, q)
				}
			}
		}()
	}
	for _, q := range queues {
		next = earlier(next, p.kqueueTimers(q, now))
		p.watched(q)
		p.watchedPipes(q)
		next = earlier(next, p.watchedKQs(q, now))
		p.watchedVnodes(q)
		if q.fs != nil {
			for _, event := range p.pollNotes(q.fs, len(q.fs.notes)) {
				event.flags &^= evAdd | evEnable
				q.ready = append(q.ready, event)
			}
		}
		if q.servicer != nil || q.owner != nil || q.request == nil && len(q.ready) == 0 {
			continue
		}
		if q.id == 0 {
			p.serveBuckets(q)
			continue
		}
		events := q.pending()
		later := events[min(len(events), workerEvents):] // more than a thread is given at once
		events = events[:len(events)-len(later)]
		if t := p.startWorker(maxQoS(events), q, events); t != nil {
			q.ready, q.request, q.servicer = slices.Clone(later), nil, t
		}
	}
	return next
}

// serveBuckets starts a work queue thread for each class of service the process's own kqueue has
// events of, with that class's events alone, as xnu's kqworkq keeps a queue of events and a
// request for a thread for each class (kqwq_queue, by each note's kn_qos_index) and a thread it
// starts handles the events of its own class only (kqworkq_begin_processing). libdispatch
// handles a timer's event only on the thread that manages its events: given to a thread of
// another class with that class's events, it is lost, and the timer never fires again, where on
// a Mac it goes on (measured on macOS 27.3, tests/kernel/io/kqclasses.c). A class whose thread has not returned
// waits for it; the others do not. The event manager's class is served first, then the higher
// classes, as XNU's workq_threadreq_select takes their requests.
func (p *Process) serveBuckets(q *kqueue) {
	events := q.pending()
	if !slices.ContainsFunc(events, func(event kevent) bool { return q.buckets[kqBucket(uint64(event.qos))] == nil }) {
		return // every class with events has its thread out
	}
	byBucket := map[uint64][]kevent{}
	for _, event := range events {
		b := kqBucket(uint64(event.qos))
		byBucket[b] = append(byBucket[b], event)
	}
	given := map[uint64]int{} // how many of each class's first events went to its thread
	for _, b := range slices.Backward(slices.Sorted(maps.Keys(byBucket))) {
		if q.buckets[b] != nil {
			continue // until the thread handling that class's returns
		}
		out := byBucket[b][:min(len(byBucket[b]), workerEvents)] // more than a thread is given at once waits
		t := p.startWorker(maxQoS(out), q, out)
		if t == nil {
			break // no thread can be had now
		}
		if q.buckets == nil {
			q.buckets = map[uint64]*thread{}
		}
		q.buckets[b], given[b] = t, len(out)
	}
	if len(given) == 0 {
		return
	}
	request := q.request
	q.ready, q.request = nil, nil
	for i, event := range events {
		b := kqBucket(uint64(event.qos))
		switch {
		case given[b] > 0:
			given[b]--
		case i == 0 && request != nil:
			q.request = request
		default:
			q.ready = append(q.ready, event)
		}
	}
}

// pending is the events a thread is to be given: the request's first, then those ready.
func (q *kqueue) pending() []kevent {
	if q.request == nil {
		return q.ready
	}
	return append([]kevent{*q.request}, q.ready...)
}

// maxQoS is the highest class of service of the events, which the thread given them runs at.
func maxQoS(events []kevent) (priority uint64) {
	for _, event := range events {
		priority = max(priority, uint64(event.qos))
	}
	return priority
}

// kqueueTimers makes an event of every timer of a kqueue that is due, and reports when the next
// is (zero: none is armed). Those due are told in the order they came due, and those due
// together in the order of their idents, the same every time; one that came due while it was
// disabled fires once it is enabled.
func (p *Process) kqueueTimers(q *kqueue, now time.Time) (next time.Time) {
	var due []uint64
	for ident, t := range q.timers {
		switch {
		case t.event.flags&evDisable != 0:
		case t.event.pending != 0: // its event was taken back as it was disabled
			due = append(due, ident)
		case !t.armed:
		case t.deadline.After(now):
			next = earlier(next, t.deadline)
		default:
			due = append(due, ident)
		}
	}
	slices.SortFunc(due, func(a, b uint64) int {
		return cmp.Or(q.timers[a].deadline.Compare(q.timers[b].deadline), cmp.Compare(a, b))
	})
	for _, ident := range due {
		t := q.timers[ident]
		// How many times it fired: what it had before its event was taken back as it was
		// disabled, and every period that has passed since it was due, from which it is due
		// again, as xnu's filt_timerprocess counts a repeating timer's intervals.
		fired := int64(t.event.pending)
		t.event.pending = 0
		if t.armed && !t.deadline.After(now) {
			fired++
			if period := timerPeriod(t.event); period > 0 {
				late := int64(now.Sub(t.deadline) / period)
				fired += late
				t.deadline = t.deadline.Add(time.Duration(late+1) * period)
			} else {
				t.armed = false
			}
		}
		if i := slices.IndexFunc(q.ready, func(e kevent) bool { return e.filter == filterTimer && e.ident == ident }); i >= 0 {
			q.ready[i].data += fired // its event is not out yet: one event, of every time
			continue
		}
		event := t.event
		event.data, event.pending = fired, 0
		q.ready = append(q.ready, event)
		if !handedOut(&t.event) {
			delete(q.timers, ident)
		}
	}
	return next
}

// timerPeriod is how far apart a timer of a workloop or the work queue's kqueue fires again:
// one that is due at a time, set to fire once or not after a time to come, fires once (xnu's
// filt_timervalidate).
func timerPeriod(c kevent) time.Duration {
	if d := timerDuration(c); c.fflags&noteAbsolute == 0 && c.flags&evOneshot == 0 && d > 0 {
		return d
	}
	return 0
}

// changeKQ handles EVFILT_READ (and rejects EVFILT_WRITE with EINVAL) on a user kqueue()
// descriptor watched from a workqueue or workloop kqueue (XNU kqueue_kqfilter in
// bsd/kern/kern_event.c:5131, as measured on macOS 27.2.1; used by iostat via libdispatch).
func (p *Process) changeKQ(q *kqueue, c kevent) bool {
	key := pipeWatch{c.filter, c.ident, c.udata}
	w, ok := q.kqs[key]
	_, isKQ := p.fds[c.ident].(*userKqueue)
	dropReady := func() { q.takeReady(key.filter, key.ident, key.udata, false) }
	switch {
	case c.flags&evDelete != 0 && ok:
		delete(q.kqs, key)
		dropReady()
	case ok && c.flags&evAdd == 0 && c.flags&evEnable != 0:
		w.flags &^= evDisable
		q.kqs[key] = w
	case ok && c.flags&evAdd == 0 && c.flags&evDisable != 0:
		w.flags |= evDisable
		q.kqs[key] = w
		dropReady()
	case !isKQ:
		return ok
	case c.filter != filterRead:
		q.refuse(c, eINVAL)
	case c.flags&evAdd != 0:
		q.kqs[key] = c
		if c.flags&evDisable != 0 {
			dropReady()
		}
	}
	return true
}

// userKqueueReadyCount non-destructively counts pending ready events on a user kqueue
// (matching XNU filt_kqprocess returning kq->kq_count) and returns the earliest timer deadline.
func (p *Process) userKqueueReadyCount(uq *userKqueue, now time.Time) (count int64, next time.Time) {
	return p.userKqueueReadyCountVisited(uq, now, nil)
}

func (p *Process) userKqueueReadyCountVisited(uq *userKqueue, now time.Time, visited map[*userKqueue]bool) (count int64, next time.Time) {
	if visited[uq] {
		return 0, time.Time{}
	}
	if visited == nil {
		visited = map[*userKqueue]bool{uq: true}
	} else {
		visited[uq] = true
	}
	for _, n := range uq.notes {
		if n.last {
			count++
			continue
		}
		if n.disabled || n.never {
			continue
		}
		edge := n.event.flags&evClear != 0
		switch n.event.filter {
		case filterUser, filterAIO, filterLIO:
			if n.active {
				count++
			}
		case filterTimer:
			if n.once {
				continue
			}
			if !n.deadline.After(now) {
				count++
			} else {
				next = earlier(next, n.deadline)
			}
		case filterRead, filterWrite, filterExcept:
			f := p.fds[n.event.ident]
			if f == nil {
				continue
			}
			if uq, ok := f.(*userKqueue); ok {
				if n.event.filter != filterRead {
					continue
				}
				innerCount, innerDue := p.userKqueueReadyCountVisited(uq, now, visited)
				next = earlier(next, innerDue)
				if innerCount == 0 {
					continue
				}
				if edge && !n.fresh && n.seen == uq.changes+uint64(innerCount) {
					continue
				}
				count++
				continue
			}
			if !f.watchable() {
				continue
			}
			data, ended, least, _ := n.descriptorStatus(f)
			if !ended && data < least {
				continue
			}
			told := f.told(p, n.event.filter)
			if n.idleLocalRead(f, told) || edge && !n.fresh && n.seen == told {
				continue
			}
			count++
		case filterFS:
			if n.fsEvents != 0 {
				count++
			}
		case filterVnode:
			if n.vanished || n.vnode != nil && n.vnode.got != 0 {
				count++
			}
		case filterSignal:
			if n.signals > 0 {
				count++
			}
		case filterMachport:
			target := p.owned(uint32(n.event.ident))
			if target == nil || p.readable(target) == nil {
				continue
			}
			if edge && !n.fresh && n.seen == p.portEnqueued(target) {
				continue
			}
			count++
		case filterProc:
			if p.m.ended(uint32(n.event.ident)) != nil && n.flags&noteExit != 0 {
				count++
			} else if n.procEvents != 0 {
				count++
			}
		}
	}
	return count, next
}

// watchedKQs delivers EVFILT_READ events to q when a watched user kqueue has pending events.
func (p *Process) watchedKQs(q *kqueue, now time.Time) (next time.Time) {
	if len(q.kqs) == 0 {
		return next
	}
	keys := slices.SortedFunc(maps.Keys(q.kqs), func(a, b pipeWatch) int {
		return cmp.Or(cmp.Compare(a.ident, b.ident), cmp.Compare(b.filter, a.filter), cmp.Compare(a.udata, b.udata))
	})
	for _, key := range keys {
		w := q.kqs[key]
		uq, ok := p.fds[key.ident].(*userKqueue)
		if !ok {
			delete(q.kqs, key)
			continue
		}
		if w.flags&evDisable != 0 || slices.ContainsFunc(q.ready, func(e kevent) bool { return e.filter == key.filter && e.ident == key.ident && e.udata == key.udata }) {
			continue
		}
		count, due := p.userKqueueReadyCount(uq, now)
		next = earlier(next, due)
		if count == 0 {
			continue
		}
		event := w
		event.flags &^= evAdd | evEnable | evVanished
		event.fflags = 0
		event.data = count
		q.ready = append(q.ready, event)
		switch {
		case w.flags&evOneshot != 0:
			delete(q.kqs, key)
		case w.flags&evDispatch != 0:
			w.flags |= evDisable
			q.kqs[key] = w
		}
	}
	return next
}

// finish is a work queue thread saying it is done with what it was started for, with the changes
// it has for the kqueue it served.
func (p *Process) finish(t *thread, changes, n uint64) {
	q := t.serving
	if q == nil {
		q = p.kqueue(0)
	}
	refused := len(q.errors)
	p.change(q, p.readKevents(changes, n))
	if len(q.errors) > refused {
		// From XNU bsd/pthread/pthread_workqueue.c (workq_kernreturn) and bsd/kern/kern_event.c
		// (kevent_workq_internal): when a returning workqueue/workloop thread passes changes that
		// produce error events (e.g. ESTALE from a concurrent multi-core workloop update), deliver
		// those error events back to libpthread's workqueue entry point instead of parking.
		errs := slices.Clone(q.errors[refused:])
		q.errors = q.errors[:refused]
		p.relaunchWorker(t, maxQoS(errs), q, errs)
		return
	}
	q.released(t)
	t.serving = nil
	if t.state == runnable { // unless one of the changes was to wait
		t.state = parked
	}
}

// readLeast is how much a read filter needs there to be before it fires: what NOTE_LOWAT
// asked for, and at least one byte.
func readLeast(filter int16, asked kevent) int64 {
	if filter == filterRead && asked.fflags&noteLowWater != 0 {
		return max(asked.data, 1)
	}
	return 1
}
