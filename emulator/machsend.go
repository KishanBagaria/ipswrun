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
	port *port
	call message
	sent machMessage
}

// ipc_kmsg_copyout_pseudo returns a failed send to the sender with its
// ports in the original order. A copied or made send right comes back as
// an extra user reference, and a made reply right gets its own name.
// limit(diverge): Mach send timeout leaves vouchers and auxiliary data unchanged.
func (p *Process) returnSend(s *pendingSend) {
	m, sent := s.call, s.sent
	body := sent.data
	destType, replyType := m.bits&31, m.bits>>8&31
	remote := p.giveOut(carried{port: s.port, disposition: arriving(destType)}, p)
	local := p.giveOut(sent.reply, p)
	p.copyoutBody(sent, body)
	bits := m.bits&0x801f0000 | arriving(destType) | arriving(replyType)<<8
	le.PutUint32(body, bits)
	le.PutUint32(body[4:], uint32(len(body)))
	le.PutUint32(body[8:], remote)
	le.PutUint32(body[12:], local)
	le.PutUint32(body[20:], m.id)
	// A read-only message still returns MACH_SEND_TIMED_OUT with the
	// rights copied out, as measured on macOS 27.2.1.
	prev := p.checkProt
	p.checkProt = true
	p.writes(m.msg, body)
	p.checkProt = prev
}

func (p *Process) waitToSend(s *pendingSend) int64 {
	m, q := s.call, s.port
	if m.option&machSendTimeout != 0 && m.timeout == 0 {
		p.returnSend(s)
		return sendTimedOut
	}
	if len(q.queue) >= queueLimitKernel {
		p.returnSend(s)
		return sendNoBuffer
	}
	var deadline time.Time
	if m.option&machSendTimeout != 0 {
		deadline = p.m.clock.now().Add(time.Duration(m.timeout) * time.Millisecond)
	}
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
		// ipc_kmsg_send consumes a send even if its destination died.
		le.PutUint32(s.sent.data[16:], 0)
		post(s.port, s.sent)
		p.usage.events.Sent++
		var code int64
		if s.call.option&machRcvMsg != 0 {
			recv := handler{fn: func(p *Process, _ []uint64) int64 { return p.receiveOn(t, s.call) }}
			code = p.call(recv, nil, rcvInvalidData)
		}
		if t.state == runnable {
			t.answer = &result{x0: uint64(code)}
		}
	}
}

func (t *thread) abandonSend() {
	if s := t.sending; s != nil {
		t.sending = nil
		s.port.discardMessage(s.sent)
	}
}
