package emulator

import (
	"cmp"
	"slices"
	"time"
)

const (
	machSendTimeout  = 0x10
	sendTimedOut     = 0x10000004
	sendNoBuffer     = 0x1000000d
	queueLimitKernel = 65534 // MACH_PORT_QLIMIT_KERNEL
)

// ipc_mqueue_send_locked lets send-once replies exceed the user limit.
func (q *port) full(bits uint32) bool {
	return len(q.queue) >= queueLimitKernel || (arriving(bits&0x1f) != moveSendOnce && uint32(len(q.queue)) >= q.queueLimit())
}

type pendingSend struct {
	port      *port
	call      message
	body, aux []byte
	audit     [32]byte
}

// Keep the message bytes and sender identity across the wait. On timeout
// the sender retains its rights and a combined receive does not begin.
// limit(diverge): A blocked Mach send transfers rights and reads out-of-line memory when space becomes available, so concurrent changes to those names or buffers can affect delivery.
func (p *Process) waitToSend(q *port, m message, body, aux []byte) int64 {
	if m.bits&bitsComplex != 0 {
		if _, ok := descriptors(body, func(int, byte) {}); !ok {
			return sendTooSmall
		}
	}
	if m.option&machSendTimeout != 0 && m.timeout == 0 {
		return sendTimedOut
	}
	if len(q.queue) >= queueLimitKernel {
		return sendNoBuffer
	}
	var deadline time.Time
	if m.option&machSendTimeout != 0 {
		deadline = p.m.clock.now().Add(time.Duration(m.timeout) * time.Millisecond)
	}
	s := &pendingSend{port: q, call: m, body: body, aux: aux}
	copy(s.audit[:], p.auditToken(p.uid, p.gid, p.pid, p.version, p.auditSessionOf()))
	p.current.sending = s
	p.m.sendWaiters++
	p.wait(waitSend, uint64(m.remote), deadline, result{x0: sendTimedOut})
	return 0
}

// A receive, a limit increase, or destruction can unblock another
// process. Check after the current IPC operation has finished so a post
// cannot re-enter a receiver in the middle of taking its message.
func (m *Machine) resumeSends(now time.Time) {
	m.sendWaiters = 0
	var ready []*thread
	for _, p := range m.procs {
		if p.exited {
			continue
		}
		for _, t := range p.threads {
			s := t.sending
			if s == nil || t.state != waiting || t.kind != waitSend {
				continue
			}
			t.of = p
			m.sendWaiters++
			if s.port.dead || !s.port.full(s.call.bits) {
				ready = append(ready, t)
			}
		}
	}
	slices.SortFunc(ready, func(a, b *thread) int { return cmp.Compare(a.order, b.order) })
	for _, t := range ready {
		p, s := t.of, t.sending
		if s == nil || p.exited || (!t.deadline.IsZero() && !now.Before(t.deadline)) {
			continue
		}
		if !s.port.dead && s.port.full(s.call.bits) {
			continue
		}
		m.sendWaiters--
		t.wake()
		send := handler{fn: func(p *Process, _ []uint64) int64 {
			// ipc_kmsg_send consumes a send whose destination died
			// during the wait. post discards its contents in that case.
			return p.queueMessage(s.port, s.call, s.body, s.aux, &s.audit, "")
		}}
		code := p.call(send, nil, 0x10000002) // MACH_SEND_INVALID_DATA
		if code == 0 {
			p.usage.events.Sent++
			if s.call.option&machRcvMsg != 0 {
				recv := handler{fn: func(p *Process, _ []uint64) int64 { return p.receiveOn(t, s.call) }}
				code = p.call(recv, nil, rcvInvalidData)
			}
		}
		if t.state == runnable {
			t.answer = &result{x0: uint64(code)}
		}
	}
}
