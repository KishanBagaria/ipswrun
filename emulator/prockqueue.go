package emulator

import (
	"cmp"
	"fmt"
	"slices"
)

const knoteInfoSize = 104 // struct kevent_extinfo

// XNU pid_kqueueinfo returns a file header and kqueue_info. The workqueue
// descriptor (-1) has no file header and is created on first use.
func (p *Process) procKqueueInfo(about *Process, name uint32, extended bool, buf uint64, size uint32, a []uint64) int64 {
	var out [168]byte
	var count int64
	var block, state uint32
	if int32(name) == -1 {
		w := about.kqueues[0]
		if w == nil {
			return 0
		}
		if !w.idle() {
			p.unimplemented("proc_info of an active workqueue kqueue", a)
			return -eNOSYS
		}
		if extended {
			return 0
		}
		block, state = keventSize, 0x60 // PROC_KQUEUE_QOS | PROC_KQUEUE_WORKQ
	} else {
		n := uint64(name)
		q, ok := about.fds[n].(*userKqueue)
		if !ok {
			return -eBADF
		}
		if extended {
			return p.procKnotes(about, q, buf, size, a)
		}
		copy(out[:24], about.fillFileInfo(n, q, false))
		for fd, file := range about.fds {
			if fd != n && file == q {
				out[4] |= 1 // PROC_FP_SHARED
				break
			}
		}
		switch q.eventSize {
		case 0:
			block = keventSize32
		case keventSize32:
			block, state = keventSize32, 8
		case keventSize64:
			block, state = keventSize64, 16
		case keventSize:
			block, state = keventSize, 32
		}
		for _, t := range about.threads {
			if t.state == waiting && t.kevent != nil && t.kevent.q == q {
				state |= 2 // PROC_KQUEUE_SLEEP
			}
		}
		count, _ = about.userKqueueReadyCount(q, about.m.clock.now())
	}
	le.PutUint16(out[28:], 0o10000) // S_IFIFO
	le.PutUint64(out[112:], uint64(count))
	le.PutUint32(out[128:], block)
	le.PutUint32(out[160:], state)
	if !p.writes(buf, out[:]) {
		return -eFAULT
	}
	return int64(len(out))
}

// XNU pid_kqueue_extinfo walks fd lists first, then hash buckets, newest
// first within each list. A short array still returns the full note count.
func (p *Process) procKnotes(about *Process, q *userKqueue, buf uint64, size uint32, a []uint64) int64 {
	room := min(len(q.notes), int(size/knoteInfoSize), 128*1024)
	if room == 0 {
		return int64(len(q.notes))
	}
	key := func(n *knote) uint64 {
		id := n.event.ident
		switch n.event.filter {
		case filterRead, filterWrite, filterVnode, filterSock, -15:
			return id
		}
		// limit(diverge): The knote hash table has 64 buckets on the measured Mac. Other kernels may use another CONFIG_KN_HASHSIZE.
		return 1<<32 + ((id ^ (id >> 8)) & 63)
	}
	notes := slices.Clone(q.notes)
	slices.Reverse(notes)
	slices.SortStableFunc(notes, func(x, y *knote) int { return cmp.Compare(key(x), key(y)) })
	now := about.m.clock.now()
	out := make([]byte, room*knoteInfoSize)
	for i, n := range notes[:room] {
		e := n.event
		var state uint32
		// kevent_extinfo_emit exposes the stored priority, which is
		// unspecified on ordinary descriptor kqueues.
		e.qos = 0
		if n.deferred {
			state |= 0x80 // KN_DEFERDELETE
		}
		if n.vanish {
			state |= 0x200 // KN_REQVANISH
		}
		saved := e.fflags
		e.fflags = 0
		switch e.filter {
		case filterUser:
			saved = n.flags
		case filterRead, filterWrite, filterExcept:
		case filterMachport:
			e.ext[3] = 0 // filt_machportsanitizedcopyout
		case filterVnode:
			if n.vnode != nil {
				saved, e.fflags = n.vnode.want, n.vnode.got
			} else {
				state |= 0x400 // KN_VANISHED survives delivery until deletion
				e.fflags = n.flags
			}
		case filterFS, filterProc:
			e.data = 0
			e.flags |= evClear
			if e.filter == filterFS {
				e.fflags = n.fsEvents
			}
			if e.filter == filterProc {
				saved, e.fflags = n.flags, n.procEvents
				if about.m.ended(uint32(e.ident)) != nil {
					e.flags |= evEOF | evOneshot
					e.fflags |= saved & (noteExit | noteExitStatus)
				}
			}
		case filterTimer:
			about.procTimerNote(n, &e)
		case filterSignal:
			e.data = 0 // filt_sigattach ignores the incoming data
		default:
			p.unimplemented(fmt.Sprintf("proc_info extended knote filter %d", e.filter), a)
			return -eNOSYS
		}
		disabled := n.disabled && !n.last
		if disabled {
			state |= 4 // KN_DISABLED
		}
		// Reuse the non-consuming poll path, including edge-triggered watches.
		note := *n
		note.disabled = false
		ready, _ := about.userKqueueReadyCount(&userKqueue{notes: []*knote{&note}}, now)
		// Dispatch deactivates a knote even when the filter retains
		// its trigger or flags for the next enable.
		if disabled && (n.vnode != nil && n.vnode.dispatched || e.filter == filterUser && !n.fresh) {
			ready = 0
		}
		if ready != 0 {
			state |= 1 // KN_ACTIVE
			if !disabled {
				state |= 2 // KN_QUEUED
			}
		}
		b := out[i*knoteInfoSize:]
		le.PutUint64(b[72:], uint64(e.data))
		le.PutUint32(b[80:], state)
		le.PutUint32(b[84:], saved)
		e.xflags, e.data = 0, 0
		copy(b, e.bytes())
	}
	if !p.writes(buf, out) {
		return -eFAULT
	}
	return int64(len(q.notes))
}

// XNU filt_timer_set_params stores deadline, leeway and interval in Mach
// ticks. Even a relative one-shot retains its interval in the record.
func (p *Process) procTimerNote(n *knote, e *kevent) {
	const noteLeeway = 0x10
	c := n.event
	ticks := func(value uint64) uint64 {
		if c.fflags&noteMachTime != 0 {
			return value
		}
		return nanosecondsToTicks(uint64(timerDuration(kevent{fflags: c.fflags, data: int64(value)})))
	}
	e.ext[0] = nanosecondsToTicks(uint64(max(n.deadline.Sub(p.m.clock.boot), 0)))
	if c.fflags&noteLeeway != 0 {
		e.ext[1] = ticks(c.ext[1])
	} else {
		e.ext[1] = 0
	}
	switch {
	case c.fflags&noteAbsolute != 0:
		e.data = 0
		if c.fflags&noteMachTime != 0 {
			e.ext[0] = uint64(c.data) // preserve the caller's exact ticks
		}
	case c.data < 0:
		e.ext[0], e.data = 0, 0
	default:
		e.data = int64(ticks(uint64(c.data)))
	}
}
