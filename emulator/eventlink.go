package emulator

import (
	"math"
	"slices"
	"time"
)

// Each send right names one end. Signals advance the opposite end, even
// when nobody is associated yet. See XNU osfmk/ipc/ipc_eventlink.c.
type eventlink struct {
	peer                 *port // nil once either end has been destroyed
	bound                *thread
	associated, wildcard bool
	count, threshold     uint64
}

func migEventlinkCreate(p *Process, body []byte) migReply {
	if len(body) != 36 || le.Uint32(body[32:]) != 1 {
		return migCode(kernInvalidArg)
	}
	a, b := &port{m: p.m}, &port{m: p.m}
	a.object = &eventlink{peer: b, threshold: math.MaxUint64}
	b.object = &eventlink{peer: a, threshold: math.MaxUint64}
	return migReply{complex: true, body: slices.Concat(le32(2), portDescriptor(p.sendRight(a), moveSend), portDescriptor(p.sendRight(b), moveSend))}
}

func (e *eventlink) request(p *Process, id uint32, body []byte) (migReply, bool) {
	switch id {
	case 716201: // mach_eventlink_destroy consumes a send right
		if len(body) != 24 {
			return migReply{}, false
		}
		e.released()
		destroy(p.names[p.asked.remote].port)
	case 716202: // mach_eventlink_associate
		if len(body) != 84 || le.Uint32(body[24:]) != 1 || body[39] != 0 {
			return migReply{}, false
		}
		if e.peer == nil {
			return migCode(kernTerminated), true
		}
		name, opt := le.Uint32(body[28:]), le.Uint32(body[80:])
		t := p.controlThread(name)
		if (opt == 1 && name != 0) || (opt != 1 && t == nil) {
			return migCode(kernInvalidArg), true
		}
		for off := 48; off < 80; off += 8 {
			if le.Uint64(body[off:]) != 0 {
				return migCode(kernInvalidArg), true
			}
		}
		if e.associated {
			return migCode(13), true // KERN_NAME_EXISTS
		}
		e.associated, e.wildcard, e.bound = true, opt == 1, t
	case 716203: // mach_eventlink_disassociate
		if len(body) != 36 {
			return migReply{}, false
		}
		if e.peer == nil {
			return migCode(kernTerminated), true
		}
		if le.Uint32(body[32:]) != 0 || !e.associated {
			return migCode(kernInvalidArg), true
		}
		e.disassociate()
	default:
		return migReply{}, false
	}
	return migCode(0), true
}

func (e *eventlink) released() {
	if e.peer != nil {
		other := e.peer.object.(*eventlink)
		e.disassociate()
		other.disassociate()
		e.peer, other.peer = nil, nil
	}
}

func (e *eventlink) disassociate() {
	e.wake(kernTerminated)
	e.associated, e.wildcard, e.bound = false, false, nil
}

func (e *eventlink) wake(code uint64) {
	e.threshold = math.MaxUint64
	for _, p := range e.peer.m.procs {
		for _, t := range p.threads {
			if t.state == waiting && t.kind == waitEventlink && t.link.object == e {
				count := t.key + 1
				if code != 0 {
					count = t.late.x0
				}
				t.answer = &result{x0: eventlinkResult(code, count)}
				t.wake()
				if code == 0 {
					return
				} // Only forced wakeups release every waiter.
			}
		}
	}
}

func (e *eventlink) signal() {
	other := e.peer.object.(*eventlink)
	other.count++
	if other.count > other.threshold {
		other.wake(0)
	}
}

func eventlinkResult(code, count uint64) uint64 { return code<<56 | count&((1<<56)-1) }

func (p *Process) eventlinkPort(name uint32) (*port, uint64) {
	r := p.names[name]
	if r == nil || r.port != nil && r.port.dead {
		return nil, kernInvalidName
	}
	if r.sends == 0 || r.port == nil {
		return nil, kernInvalidRight
	}
	e, ok := r.port.object.(*eventlink)
	if !ok {
		return nil, 20 // KERN_INVALID_CAPABILITY
	}
	if e.peer == nil {
		return nil, kernTerminated
	}
	return r.port, 0
}

func sysEventlinkSignal(p *Process, a []uint64) int64 {
	q, code := p.eventlinkPort(uint32(a[0]))
	if code == 0 {
		q.object.(*eventlink).signal() // signal_count is ignored
	}
	return int64(eventlinkResult(code, 0))
}

func sysEventlinkWait(p *Process, a []uint64) int64 {
	return p.eventlinkWait(uint32(a[0]), a[1], a[2], uint32(a[3]), uint32(a[4]), false)
}

func sysEventlinkSignalWait(p *Process, a []uint64) int64 {
	return p.eventlinkWait(uint32(a[0]), a[1], a[3], uint32(a[4]), uint32(a[5]), true)
}

// XNU arms the wait before signaling. A timeout or interruption leaves
// the threshold armed, including for an associate-on-wait endpoint.
func (p *Process) eventlinkWait(name uint32, count, deadline uint64, clock, opt uint32, signal bool) int64 {
	if clock != 1 {
		return int64(eventlinkResult(kernInvalidArg, count))
	}
	q, code := p.eventlinkPort(name)
	if code != 0 {
		return int64(eventlinkResult(code, count))
	}
	e := q.object.(*eventlink)
	if !e.wildcard && e.bound != p.current || e.wildcard && e.threshold != math.MaxUint64 {
		return int64(eventlinkResult(kernInvalidArg, count))
	}
	switch {
	case count < e.count: // already satisfied
	case opt&1 != 0:
		code = kernTimedOut
	default:
		e.threshold = count
		var due time.Time
		if deadline != 0 {
			due = p.m.clock.boot.Add(ticksToDuration(int64(min(deadline, math.MaxInt64))))
		}
		p.current.link = q
		p.wait(waitEventlink, count, due, result{x0: eventlinkResult(kernTimedOut, e.count)})
	}
	if signal {
		e.signal()
	}
	return int64(eventlinkResult(code, e.count))
}
