package emulator

import (
	"fmt"
	"math"
	"slices"
	"time"
)

// A kqueue of a guest's own, made with kqueue and asked with kevent: events it makes happen
// itself, timers, the ends of pipes, processes ending, and the changes of files (see
// kqvnode.go). Each thing watched is a note, kept as it was asked for; kevent takes changes to the notes and returns the ones that have
// something to say, waiting for one if it is told to. libdispatch's kqueues, which have no
// descriptor and hand their events to threads of the work queue, are in kevent.go. What a Mac's
// kernel does was measured with tests/kernel/io/kqueue.c.

const (
	noteControl = 0xC0000000 // of a user's event: what a change does with its flags
	noteAnd     = 0x40000000
	noteOr      = 0x80000000
	noteCopy    = 0xC0000000
	noteFlags   = 0x00FFFFFF

	keventSize32 = 32 // struct kevent
	keventSize64 = 48 // struct kevent64_s
)

// userKqueue is a kqueue with a descriptor.
type userKqueue struct {
	fdBase
	notes     []*knote
	eventSize uint64 // of the events it was first asked with: it is asked with no other
	changes   uint64 // monotonic count of mutations/triggers on this kqueue (for nested EV_CLEAR watches)
}

func (userKqueue) accessMode() uint64 { return 2 }
func (q *userKqueue) polled(p *Process, events uint16) (uint16, bool) {
	if events&0x1E00 != 0 || events&pollWriting != 0 {
		// As measured on macOS 27.2.1: four unknown bits or any write event immediately reports POLLNVAL.
		return pollInvalid, true
	}
	if events&pollReading != 0 {
		if count, _ := p.userKqueueReadyCount(q, p.m.clock.now()); count > 0 {
			return events & pollReading, true
		}
	}
	return 0, true
}

// knote is one thing a kqueue watches.
type knote struct {
	event      kevent // as it was asked for, which is how it is returned
	flags      uint32 // user flags, process mask, or detached vnode notifications
	disabled   bool
	deferred   bool          // taken away while disabled, to go when it is enabled (see takenAwayLater), and
	last       bool          // enabled since, so its last event is due
	vanish     bool          // asked to be told when what it watches is gone (EV_VANISHED)
	vanished   bool          // its descriptor was closed, which it is to tell once it is enabled (see vnodeClosed)
	active     bool          // a triggered user event or an active local datagram read
	deadline   time.Time     // of a timer: when it is next due,
	period     time.Duration // how far apart, and
	once       bool          // whether it is due only once, which it then was
	seen       uint64        // of a pipe watched for what is new: how much had happened to it when last told
	fresh      bool          // and that it was just watched, or watched again: what is ready then is told, as measured
	never      bool          // nothing here says when it happens (see sysKevent)
	signals    int64         // of a signal watch: how many times the signal was sent since it was last told
	fsEvents   uint32
	procEvents uint32      // pending EVFILT_PROC NOTE_FORK / NOTE_EXEC bits
	vnode      *vnodeWatch // of a file watched for its changes: which, and what has happened to it (see kqvnode.go)
	port       *port       // of a port watched for its messages: which it was when it was last looked at
}

func sysKqueue(p *Process, a []uint64) int64 {
	if p.full() {
		return -eMFILE
	}
	n := p.newFD(&userKqueue{})
	// Kqueue descriptors are born close-on-exec and close-on-fork (F_GETFD == 0x3 on macOS 27.2.1).
	p.cloexec[n] = true
	if p.clofork == nil {
		p.clofork = map[uint64]bool{}
	}
	p.clofork[n] = true
	return int64(n)
}

// keventWait is a kevent that waits: on which kqueue, and where its events go.
type keventWait struct {
	q            *userKqueue
	events, room uint64
}

func sysKevent(p *Process, a []uint64) int64 { return p.userKevent(a, keventSize32, a[5], 0) }

func sysKevent64(p *Process, a []uint64) int64 {
	// kern_event.c rejects KEVENT_ID_FLAG_USER before reading the timeout.
	// Other unknown bits are masked off. STACK_DATA has no effect without
	// a data_out buffer, which the legacy interface doesn't take.
	const idFlags = 0x400 | 0x20000 | 0x40000 // WORKLOOP, MUST_EXIST, MUST_NOT_EXIST
	if a[5]&idFlags != 0 {
		return -eINVAL
	}
	return p.userKevent(a, keventSize64, a[6], a[5]&(keventFlagImmediate|keventFlagErrorEvents|keventWorkq))
}

// userKevent is kevent/kevent64/kevent_qos on a user kqueue descriptor.
func (p *Process) userKevent(a []uint64, size, timeout, flags uint64) int64 {
	var deadline time.Time
	nchanges, room := int(int32(a[2])), int(int32(a[4]))
	if size == keventSize64 {
		// kevent_legacy_get_deadline runs before lookup, even with no
		// events requested. XNU timespec_is_valid accepts exactly 1e9 ns.
		if timeout != 0 && flags&keventFlagImmediate == 0 {
			ts := p.read(timeout, 16)
			sec, ns := le.Uint64(ts), le.Uint64(ts[8:])
			if sec > math.MaxInt32 || ns > uint64(time.Second) {
				return -eINVAL
			}
			deadline = p.after(relative(sec, ns))
			if deadline.IsZero() {
				flags |= keventFlagImmediate
			}
		}
		timeout = 0
		// kevent_internal loops only while each signed count is positive.
		nchanges, room = max(0, nchanges), max(0, room)
		if flags&keventWorkq != 0 {
			if room > 0 && flags&keventFlagErrorEvents == 0 {
				return -eINVAL
			}
			p.kqueue(0) // kevent_get_kqwq creates the queue regardless of fd.
			if nchanges > 0 {
				p.unimplemented("kevent64 work queue changes", a)
				return -eNOSYS
			}
			return 0
		}
	}
	q, ok := p.fds[a[0]].(*userKqueue)
	if !ok {
		return -eBADF
	}
	if nchanges < 0 || room < 0 || q.eventSize != 0 && q.eventSize != size {
		return -eINVAL
	}
	q.eventSize = size
	// A change that fails, or that asks for a receipt, is answered in the events if there is
	// room, and otherwise the first failure is the call's.
	var answers []kevent
	for i := range nchanges {
		c := p.readKevent(a[1]+uint64(i)*size, size)
		p.noteInts("  kevent on descriptor %d: filter %#x ident %#x flags %#x fflags %#x data %#x", a[0], uint64(uint16(c.filter)), c.ident, uint64(c.flags), uint64(c.fflags), uint64(c.data))
		errno := p.changeNote(q, c)
		switch {
		case errno == 0 && c.flags&evReceipt == 0:
		case len(answers) < room:
			c.flags, c.data = c.flags|evError, -errno
			answers = append(answers, c)
		case errno != 0:
			return errno
		}
	}
	if flags&keventFlagErrorEvents != 0 || len(answers) > 0 || room == 0 {
		p.writeUserKevents(a[3], answers, size)
		if nchanges > 0 {
			p.serveKevents()
		}
		return int64(len(answers))
	}
	if events := p.pollNotes(q, room); len(events) > 0 {
		p.writeUserKevents(a[3], events, size)
		if nchanges > 0 {
			p.serveKevents()
		}
		return int64(len(events))
	}
	if flags&keventFlagImmediate != 0 {
		if nchanges > 0 {
			p.serveKevents()
		}
		return 0
	}
	if timeout != 0 {
		if deadline = p.after(relative(p.u64(timeout), p.u64(timeout+8))); deadline.IsZero() {
			if nchanges > 0 {
				p.serveKevents()
			}
			return 0
		}
	}
	// To wait for what nothing here makes happen would be to wait for good, where a Mac may not.
	if at := slices.IndexFunc(q.notes, func(n *knote) bool { return n.never && !n.disabled }); at >= 0 {
		p.unimplemented(fmt.Sprintf("kevent that waits for events of filter %d", q.notes[at].event.filter), a)
		return -eNOSYS
	}
	// Waiting with EV_CLEAR or NOTE_LOWAT on a host pipe/socket stdin that already has unread
	// bytes cannot be woken by level-triggered host poll without consuming bytes.
	for _, n := range q.notes {
		if !n.disabled && n.event.filter == filterRead {
			if sf, ok := p.fds[n.event.ident].(*stdioFile); ok && sf.isWaitableHostStdin() {
				if readable, ended := hostFDInput(sf.host, sf.input()).hostReadable(); readable && !ended {
					p.unimplemented("kevent EV_CLEAR/NOTE_LOWAT waiting on a non-empty host stdin pipe", a)
					return -eNOSYS
				}
			}
		}
	}
	p.current.kevent = &keventWait{q: q, events: a[3], room: uint64(room)}
	p.wait(waitKevent, 0, deadline, result{})
	return 0
}

func (p *Process) readKevent(addr, size uint64) kevent {
	b := p.read(addr, size)
	if size == keventSize {
		return kevent{
			ident: le.Uint64(b), filter: int16(le.Uint16(b[8:])), flags: le.Uint16(b[10:]), qos: le.Uint32(b[12:]),
			udata: le.Uint64(b[16:]), fflags: le.Uint32(b[24:]), xflags: le.Uint32(b[28:]), data: int64(le.Uint64(b[32:])),
			ext: [4]uint64{le.Uint64(b[40:]), le.Uint64(b[48:]), le.Uint64(b[56:]), le.Uint64(b[64:])},
		}
	}
	c := kevent{ident: le.Uint64(b), filter: int16(le.Uint16(b[8:])), flags: le.Uint16(b[10:]), fflags: le.Uint32(b[12:]), data: int64(le.Uint64(b[16:])), udata: le.Uint64(b[24:])}
	if size == keventSize64 {
		c.ext[0], c.ext[1] = le.Uint64(b[32:]), le.Uint64(b[40:])
	}
	return c
}

func (p *Process) writeUserKevents(addr uint64, events []kevent, size uint64) {
	var out []byte
	for _, e := range events {
		if size == keventSize {
			out = append(out, e.bytes()...)
			continue
		}
		b := le64(e.ident, 0, uint64(e.data), e.udata, e.ext[0], e.ext[1])
		le.PutUint16(b[8:], uint16(e.filter))
		le.PutUint16(b[10:], e.flags)
		le.PutUint32(b[12:], e.fflags)
		out = append(out, b[:size]...)
	}
	if len(out) > 0 {
		p.write(addr, out)
	}
}

// changeNote makes one change to a kqueue: a note added, deleted, or told something. It returns
// the error the change fails with.
func (p *Process) changeNote(q *userKqueue, c kevent) int64 {
	// knote_reset_priority discards submitted priorities on a descriptor kqueue.
	c.qos = 0
	return p.registerNote(q, c)
}

func (p *Process) registerNote(q *userKqueue, c kevent) int64 {
	if c.flags&evVanished != 0 && c.flags&(evAdd|dispatched) != evAdd|dispatched {
		// To be told that what is watched goes is asked only as libdispatch adds a note, of any
		// filter (xnu's kevent_register, and measured, tests/kernel/io/kqvanish.c).
		return -eINVAL
	}
	if c.flags&evDisable != 0 { // disabling overrules enabling (xnu's kevent_register)
		c.flags &^= evEnable
	}
	if c.filter == filterMachport {
		c.ident = uint64(uint32(c.ident)) // mach_port_name_t is 32-bit, as measured on macOS 27.2.1
	}
	at := slices.IndexFunc(q.notes, func(n *knote) bool {
		if n.event.ident != c.ident || n.event.filter != c.filter {
			return false
		}
		// AIO and LIO completions are registered with EV_UDATA_SPECIFIC.
		// EV_DELETE must name that same note, including its udata (aioreap.c).
		if c.filter == filterFS && (n.event.flags|c.flags)&evSpecific != 0 {
			return n.event.flags&c.flags&evSpecific != 0 && n.event.udata == c.udata
		}
		if c.filter == filterAIO || c.filter == filterLIO {
			return c.flags&evSpecific != 0 && n.event.udata == c.udata
		}
		return true
	})
	switch {
	case c.flags&evDelete != 0:
		if at < 0 {
			return -eNOENT
		}
		if n := q.notes[at]; takenAwayLater(n.event, c, n.disabled) {
			n.deferred = true
			return -eINPROGRESS
		}
		q.notes = slices.Delete(q.notes, at, at+1)
		return 0
	case at >= 0 && q.notes[at].deferred:
		// Kept only until it is enabled, which gives its last event; nothing else is told it.
		if c.flags&evEnable != 0 {
			q.notes[at].last = true
			q.changes++
		}
		return 0
	case at < 0 && c.flags&evAdd == 0:
		return -eNOENT
	case at < 0:
		if (c.filter == filterRead || c.filter == filterWrite) && p.fds[c.ident] == q {
			return -eINVAL // self-watching a kqueue fd returns EINVAL, as measured on macOS 27.2.1
		}
		// That it is to be told when what it watches goes (EV_VANISHED) is a request, not a flag
		// its events carry (xnu's kevent_register, and measured, tests/kernel/io/kqlater.c).
		vanish := c.flags&evVanished != 0
		c.flags &^= evVanished
		n := &knote{event: c, flags: c.fflags, disabled: c.flags&evDisable != 0, vanish: vanish}
		if c.filter == filterMachport {
			n.port = p.owned(uint32(c.ident))
		}
		if errno := p.newNote(n); errno != 0 {
			return errno
		}
		q.notes = append(q.notes, n)
		q.changes++
		if _, ok := p.fds[c.ident].(*stdioFile); ok && c.filter == filterRead {
			p.m.stdinWatched = true
		}
		return 0
	}
	// A note that is there: it keeps the flags it was added with, and is told the rest.
	n := q.notes[at]
	if c.filter == filterTimer && (n.event.fflags^c.fflags)&noteAbsolute != 0 {
		return -eINVAL // filt_timertouch cannot change the clock from relative to absolute or back.
	}
	n.event.udata = c.udata
	_, pipe := p.fds[c.ident].(*pipeFD)
	pipeWatch := pipe && (c.filter == filterRead || c.filter == filterWrite)
	if c.filter != filterVnode && !pipeWatch { // vnode and pipe touches retain the original extension words.
		n.event.ext = c.ext
	}
	switch {
	case c.flags&evEnable != 0:
		n.disabled = false
	case c.flags&evDisable != 0:
		n.disabled = true
	}
	switch n.event.filter {
	case filterUser:
		n.event.data = c.data // filt_usertouch updates the saved data on every change
		switch value := c.fflags & noteFlags; c.fflags & noteControl {
		case noteAnd:
			n.flags &= value
		case noteOr:
			n.flags |= value
		case noteCopy:
			n.flags = value
		}
		if c.fflags&noteTrigger != 0 {
			n.active = true
			q.changes++
		}
		// A touch reposts a retained trigger even when NOTE_TRIGGER is absent.
		n.fresh = n.active
	case filterTimer:
		// filt_timertouch rearms even on an enable without EV_ADD.
		n.event.fflags, n.event.data, n.once = c.fflags, c.data, false
		p.armNote(n)
		q.changes++
	case filterRead, filterWrite, filterExcept:
		if sf, ok := p.fds[c.ident].(*socketFD); ok && sf.sock.tcpProto() != nil {
			n.event.fflags, n.event.data = c.fflags, c.data
			n.fresh = true
		}
		if pipeWatch {
			// filt_pipereadtouch and filt_pipewritetouch replace both
			// saved fields, even on an EV_ENABLE without EV_ADD.
			n.event.fflags, n.event.data = c.fflags, c.data
			n.fresh = true
		}
		if n.localRead(p.fds[c.ident]) {
			// filt_sortouch saves even an EV_ENABLE's new NOTE_LOWAT
			// parameters and tests readiness again.
			n.event.fflags, n.event.data = c.fflags, c.data
			n.fresh = true
			n.armLocalRead(p, p.fds[c.ident])
		} else if c.flags&evAdd != 0 {
			n.fresh = true
		}
	case filterMachport:
		if c.flags&evAdd != 0 {
			n.event.fflags = c.fflags
			n.fresh = true
		}
	case filterProc:
		if c.flags&evAdd != 0 {
			n.flags = c.fflags
			n.never = c.fflags == 0 || c.fflags&^(noteExit|noteExitStatus|noteExec|noteFork) != 0
		}
	case filterFS:
		n.event.fflags = c.fflags
	case filterVnode:
		if n.vnode != nil { // not one whose descriptor is gone (vanished)
			p.touchVnode(n.vnode, c)
		}
	}
	return 0
}

// newNote sets up a note that was just asked for.
func (p *Process) newNote(n *knote) int64 {
	c := n.event
	if sf, ok := p.fds[c.ident].(*socketFD); ok && (c.filter == filterRead || c.filter == filterWrite || c.filter == filterSock || c.filter == filterExcept || c.filter == filterVnode) {
		sf.sock.usedBy(p) // from the source (soo_kqfilter; see peerPID)
	}
	// The watches that are of a descriptor and not for reading or writing, as measured of
	// fifteen kinds: of a file's changes (EVFILT_VNODE), a pipe, a socket and a kqueue are none
	// (EINVAL); for what is out of the ordinary (EVFILT_EXCEPT) TCP reports its mark
	// and other sockets have no out-of-band data; of a socket's own events
	// (EVFILT_SOCK) a Mac tells at once, and that stops.
	if f := p.fds[c.ident]; f != nil && isNoFileFD(f) && (c.filter == filterVnode || c.filter == -13 || c.filter == filterExcept) {
		sf, isSock := f.(*socketFD)
		switch {
		case c.filter == filterVnode:
			return -eINVAL
		case !isSock: // by the last case below
		case c.filter == filterExcept && sf.sock.tcpProto() != nil:
			n.fresh = true
			return 0
		case c.filter == -13, !sf.sock.proto.acceptsExcept():
			p.unimplemented("a kqueue's watch of a socket's own events (EVFILT_SOCK), or of a control socket for what is out of the ordinary", nil)
			return -eNOSYS
		default:
			n.never = true
			p.ignored[int(c.filter)]++
			return 0
		}
	}
	switch c.filter {
	case filterAIO, filterLIO:
		return -ePERM // only the kernel registers AIO completions
	case filterUser:
		n.active = c.fflags&noteTrigger != 0
		n.fresh = n.active
	case filterTimer:
		n.event.flags |= evClear
		if c.fflags&noteAbsolute != 0 {
			n.event.flags |= evOneshot
		}
		p.armNote(n)
	case filterRead, filterWrite:
		f := p.fds[c.ident]
		if f == nil {
			return -eBADF
		}
		// Watching a kqueue fd: EVFILT_WRITE returns EINVAL; EVFILT_READ on another
		// kqueue reports its pending ready event count (as measured on macOS 27.2.1).
		if _, isKQ := f.(*userKqueue); isKQ {
			if c.filter == filterWrite {
				return -eINVAL
			}
			n.fresh = true
			break
		}
		// /dev/tty, /dev/null and directories are nothing a kqueue watches for reading or writing, as measured.
		tf, isTTY := f.(*ttyFD)
		sf, isStdio := f.(*stdioFile)
		hf, isHost := f.(*hostFileFD)
		if isTTY && tf.own || isStdio && sf.input() == inputNothing || isHost && hf.path == "/dev/null" || f.isDirectory() {
			return -eINVAL
		}
		n.never = !f.watchable()
		if !n.never {
			if _, _, _, applies := f.filtered(c.filter, c); !applies {
				n.never = true
			} else {
				n.fresh = true
				n.armLocalRead(p, f)
				if f.isRegularFile() {
					p.m.fileWatched = true
				}
			}
		}
	case filterProc:
		if p.m.process(uint32(c.ident)) == nil {
			return -eSRCH
		}
		n.never = c.fflags == 0 || c.fflags&^(noteExit|noteExitStatus|noteExec|noteFork) != 0
	case filterVnode:
		w, errno := p.watchVnode(c)
		if errno != 0 {
			return errno
		}
		n.vnode = w
	case filterSignal:
		n.event.flags |= evClear
	case filterMachport:
		name := uint32(c.ident)
		r := p.names[name]
		if name == 0 || r == nil {
			return -eNOENT
		}
		if !r.receive {
			return -eNOTSUP
		}
		n.fresh = true
	case filterFS:
		n.event.flags |= evClear
		n.event.data = 0
	default:
		return -eINVAL
	}
	if n.never {
		p.ignored[int(c.filter)]++
	}
	return 0
}

// scaleDuration multiplies count by unit, clamping non-positive counts to 0 and saturating
// positive overflows to math.MaxInt64 so distant-future timers never wrap into the past.
func scaleDuration(count int64, unit time.Duration) time.Duration {
	if count <= 0 {
		return 0
	}
	u := int64(unit)
	if count > math.MaxInt64/u {
		return math.MaxInt64
	}
	return time.Duration(count * u)
}

// ticksToDuration converts a 24 MHz tick count (125/3 ns per tick) to a duration, clamping
// non-positive counts to 0 and saturating positive overflows to math.MaxInt64.
func ticksToDuration(ticks int64) time.Duration {
	if ticks <= 0 {
		return 0
	}
	q, r := uint64(ticks)/3, uint64(ticks)%3
	const maxDur = uint64(math.MaxInt64)
	if q > maxDur/125 {
		return math.MaxInt64
	}
	ns := q*125 + r*125/3
	if ns > maxDur {
		return math.MaxInt64
	}
	return time.Duration(ns)
}

// timerDuration returns a relative EVFILT_TIMER's interval from its data and fflags units,
// clamping non-positive counts to 0 and saturating positive overflows to math.MaxInt64.
func timerDuration(c kevent) time.Duration {
	switch {
	case c.fflags&noteMachTime != 0:
		return ticksToDuration(c.data)
	case c.fflags&noteSeconds != 0:
		return scaleDuration(c.data, time.Second)
	case c.fflags&noteUseconds != 0:
		return scaleDuration(c.data, time.Microsecond)
	case c.fflags&noteNseconds != 0:
		return scaleDuration(c.data, time.Nanosecond)
	default:
		return scaleDuration(c.data, time.Millisecond)
	}
}

// armNote sets a timer's note to be due, from now.
func (p *Process) armNote(n *knote) {
	c := n.event
	if c.fflags&noteAbsolute != 0 {
		n.deadline = p.timerDeadline(c)
		if c.fflags&noteMachTime == 0 && !n.deadline.After(p.m.clock.now()) {
			// An already expired calendar deadline is stored as zero Mach ticks.
			n.deadline = p.m.clock.boot
		}
		n.period = 0
		return
	}
	d := timerDuration(c)
	n.deadline = p.m.clock.now().Add(d)
	if c.flags&evOneshot != 0 || d <= 0 {
		n.period = 0
	} else {
		n.period = d
	}
}

// Neither unp_drop leaving ECONNRESET pending on a datagram socket nor
// lowering SO_RCVLOWAT on a local stream wakes an idle read watch.
// A fresh registration and an active level watch still test readiness
// (localdgqueue.c and streamlow.c).
func (n *knote) localRead(f fd) bool {
	sf, ok := f.(*socketFD)
	if !ok || n.event.filter != filterRead {
		return false
	}
	switch sf.sock.proto.(type) {
	case *datagrams, *localStream:
		return true
	}
	return false
}

func (n *knote) armLocalRead(p *Process, f fd) {
	if n.localRead(f) {
		data, ended, least, _ := f.filtered(filterRead, n.event)
		n.active = ended || data >= least
		n.seen = f.told(p, filterRead)
	}
}

func (n *knote) idleLocalRead(f fd, told uint64) bool {
	return !n.active && n.seen == told && n.localRead(f)
}

// pollNotes are the events a kqueue has now, up to as many as there is room for, each taken as
// its note says: once, or until it is enabled again, or as often as it is asked for.
func (p *Process) pollNotes(q *userKqueue, room int) []kevent {
	now := p.m.clock.now()
	var events []kevent
	for _, n := range slices.Clone(q.notes) {
		if len(events) == room {
			break
		}
		if n.last {
			q.notes = slices.DeleteFunc(q.notes, func(other *knote) bool { return other == n })
			events = append(events, lastEvent(n.event))
			continue
		}
		if n.disabled || n.never {
			continue
		}
		if n.vanished {
			// What it watched is gone: it says so once, and is kept from then on as one that
			// was taken away with its event out is (see vnodeClosed).
			n.vanished, n.disabled, n.deferred = false, true, true
			events = append(events, vanishedEvent(n.event))
			continue
		}
		event, edge, gone := n.event, n.event.flags&evClear != 0, false
		event.fflags, event.data = 0, 0
		switch n.event.filter {
		case filterAIO, filterLIO:
			event.fflags = n.event.fflags
			p.removeAio(event.ident)
		case filterUser:
			if !n.active {
				continue
			}
			event.fflags = n.flags
			n.fresh = false
			if edge {
				n.active = false
			}
		case filterTimer:
			if n.once || n.deadline.After(now) {
				continue
			}
			event.data = 1
			if n.period > 0 {
				late := now.Sub(n.deadline) / n.period
				event.data += int64(late)
				n.deadline = n.deadline.Add((late + 1) * n.period)
			} else {
				n.once = true
			}
		case filterRead, filterWrite, filterExcept:
			f := p.fds[n.event.ident]
			if f == nil {
				gone = true
				break
			}
			if innerKQ, ok := f.(*userKqueue); ok {
				count, _ := p.userKqueueReadyCount(innerKQ, now)
				told := innerKQ.changes + uint64(count)
				fresh := n.fresh || n.seen != told
				n.fresh, n.seen = false, told
				if count == 0 {
					continue
				}
				if edge && !fresh {
					continue
				}
				event.data = count
				break
			}
			if !f.watchable() { // closed since: what watched it went with it
				gone = true
				break
			}
			data, ended, least, flags := n.descriptorStatus(f)
			event.fflags = flags
			// One watched for what is new is told when it is first watched and when
			// something has since happened that could make it ready; what happened while
			// it was not ready is not told later, as measured.
			told := f.told(p, n.event.filter)
			if n.idleLocalRead(f, told) {
				continue
			}
			fresh := n.fresh || n.seen != told
			n.fresh, n.seen = false, told
			if n.localRead(f) {
				n.active = !edge && (ended || data >= least)
			}
			if event.data = data; !ended && data < least {
				continue
			}
			if edge && !fresh {
				continue // nothing new
			}
			if ended {
				event.flags |= evEOF
				if sf, ok := f.(*socketFD); ok {
					event.fflags |= sf.sock.proto.wrong()
				}
			}
		case filterFS:
			if n.fsEvents == 0 {
				continue
			}
			event.fflags, n.fsEvents = n.fsEvents, 0
		case filterVnode:
			// What has happened to the file since it was last told, or, of a watch that is not
			// only for what is new, ever: with nothing counted, as measured.
			if n.vnode.got == 0 {
				continue
			}
			n.vnode.dispatched = n.event.flags&evDispatch != 0
			if event.fflags = n.vnode.got; edge {
				n.vnode.got = 0
			}
		case filterSignal:
			if n.signals == 0 {
				continue
			}
			event.data = n.signals
			n.signals = 0
		case filterMachport:
			target := p.owned(uint32(n.event.ident))
			if target == nil {
				// A port whose right to receive was given up is told once, as ended, and the
				// watch is over (measured on macOS 27.2.1). Of one that went to another
				// process nothing was measured, and nothing is told.
				if gone = n.port == nil || !n.port.dead; !gone {
					event.flags |= evEOF | evOneshot
					event.fflags, event.data, event.ext = 0, 0, [4]uint64{}
				}
				break
			}
			n.port = target
			told := p.portEnqueued(target)
			fresh := n.fresh || n.seen != told
			n.fresh, n.seen = false, told
			from := p.readable(target)
			if from == nil {
				continue
			}
			if edge && !fresh {
				continue
			}
			if n.event.fflags&machRcvMsg != 0 {
				rcvSize := n.event.ext[1]
				msgLen := uint64(len(from.queue[0].data))
				trailer := uint64(trailerSize(uint64(n.event.fflags)))
				event.ext[0] = n.event.ext[0]
				if rcvSize == 0 {
					event.fflags = rcvTooLarge
					event.data = int64(from.name)
					event.ext[1] = msgLen
				} else {
					// Taken through a set, the port goes to the back of the set's line, as for a
					// receive: the kernel's filter receives by the same routine (from the source,
					// filt_machportprocess; not measured of a kevent).
					target.next(true)
					into := handler{fn: func(p *Process, _ []uint64) int64 {
						return p.hand(from, message{
							option:  uint64(n.event.fflags),
							rcvMsg:  n.event.ext[0],
							rcvSize: rcvSize,
							rcvName: uint32(n.event.ident),
						})
					}}
					kr := p.call(into, nil, rcvInvalidData)
					event.fflags = uint32(kr)
					// As measured on macOS 27.2.1: a message too long for its room and not
					// to be left (MACH_RCV_LARGE) is lost, and the size said is the room's;
					// one that is left has its own size said, and whose port it is at where
					// that was asked for (MACH_RCV_LARGE_IDENTITY).
					event.data = 0
					switch {
					case kr == 0:
						event.ext[1] = msgLen + trailer
					case kr == rcvTooLarge && n.event.fflags&machRcvLarge == 0:
						event.ext[1] = rcvSize
					default:
						event.ext[1] = msgLen
						if kr == rcvTooLarge && n.event.fflags&machRcvLargeIdentity != 0 {
							event.data = int64(from.name)
						}
					}
				}
			} else {
				event.data = int64(from.name)
			}
		case filterProc:
			ended := p.m.ended(uint32(n.event.ident))
			if ended != nil && n.flags&noteExit != 0 {
				event.flags |= evEOF | evOneshot | evClear
				event.fflags = n.procEvents | noteExit
				n.procEvents = 0
				if n.flags&noteExitStatus != 0 {
					event.fflags |= noteExitStatus
					event.data = int64(ended.status())
				}
				break
			}
			if n.procEvents == 0 {
				continue
			}
			event.flags |= evClear
			event.fflags = n.procEvents
			n.procEvents = 0
		}
		switch {
		case !gone && event.flags&evOneshot != 0 && n.event.flags&dispatched == dispatched:
			n.disabled, n.deferred = true, true // kept until its event is answered (see takenAwayLater)
		case gone || event.flags&evOneshot != 0:
			q.notes = slices.DeleteFunc(q.notes, func(other *knote) bool { return other == n })
		}
		if gone {
			continue
		}
		if n.event.flags&evDispatch != 0 {
			n.disabled = true
		}
		events = append(events, event)
	}
	return events
}

// ended is the process with a pid that has exited, if there is one.
func (m *Machine) ended(pid uint32) *Process {
	for _, p := range m.procs {
		if p.pid == pid && p.exited {
			return p
		}
	}
	return nil
}

// serveKevents gives the threads that wait in kevent (or poll on a kqueue fd) the events their
// kqueues now have, and reports when the next timer of a waited-on kqueue is due.
func (p *Process) serveKevents() (next time.Time) {
	now := p.m.clock.now()
	for _, t := range p.threads {
		if t.state == waiting && t.kind == waitSelect && t.polling != nil && (t.polling.hasKQ || len(t.polling.vnodes) != 0) {
			if p.wakePoll(t) {
				continue
			}
			for _, uq := range t.polling.kqs {
				_, due := p.userKqueueReadyCount(uq, now)
				next = earlier(next, due)
			}
			continue
		}
		w := t.kevent
		if t.state != waiting || t.kind != waitKevent || w == nil {
			continue
		}
		// Receiving a Mach message can post a notification watched by
		// this same wait. Don't give the nested poll its event slots.
		t.kevent = nil
		if events := p.pollNotes(w.q, int(w.room)); len(events) > 0 {
			for _, event := range events {
				if event.filter == filterTimer {
					p.timerWake(0)
					break
				}
			}
			if w.q.eventSize == 0 {
				stopf("snapshot lacks the event size for a blocked kevent call")
			}
			p.writeUserKevents(w.events, events, w.q.eventSize)
			t.answer = &result{x0: uint64(len(events))}
			t.wake()
			continue
		}
		t.kevent = w
		_, due := p.userKqueueReadyCount(w.q, now)
		next = earlier(next, due)
	}
	return next
}

// fdClosedKevents removes descriptor-based read/write/sock watches for a closed descriptor so a
// later open reusing the same descriptor number does not inherit stale watches, as measured.
func (p *Process) fdClosedKevents(n uint64) {
	for _, f := range p.fds {
		q, ok := f.(*userKqueue)
		if !ok {
			continue
		}
		q.notes = slices.DeleteFunc(q.notes, func(note *knote) bool {
			return (note.event.filter == filterRead || note.event.filter == filterWrite || note.event.filter == filterSock || note.event.filter == filterExcept) && note.event.ident == n
		})
	}
	for _, q := range p.kqueues {
		for key := range q.pipes {
			if key.ident == n {
				delete(q.pipes, key)
			}
		}
		for key := range q.kqs {
			if key.ident == n {
				delete(q.kqs, key)
			}
		}
		q.ready = slices.DeleteFunc(q.ready, func(e kevent) bool {
			return (e.filter == filterRead || e.filter == filterWrite || e.filter == filterSock || e.filter == filterExcept) && e.ident == n
		})
	}
}

// filt_soread_common treats EVFILT_EXCEPT as a read. With NOTE_OOB,
// a pending mark reports only the number of bytes beyond it, even zero.
func (n *knote) descriptorStatus(f fd) (int64, bool, int64, uint32) {
	filter := n.event.filter
	if filter == filterExcept {
		filter = filterRead
	}
	if filter == filterRead && n.event.fflags&noteOOB != 0 {
		if sf, ok := f.(*socketFD); ok {
			if t := sf.sock.tcpProto(); t.marked() {
				data := int64(len(sf.sock.data) - t.urgent.Before)
				return data, false, data, noteOOB
			}
		}
	}
	data, ended, least, _ := f.filtered(filter, n.event)
	return data, ended, least, 0
}
