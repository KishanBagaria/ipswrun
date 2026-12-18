package emulator

const (
	machSendNotify = 0x80
	portDNRequest  = 0x80000000
	portSPRequest  = 0x40000000
	portSPDelayed  = 0x20000000
)

// notifyRight is the right to send once that a notification is asked to go to, of a disposition
// that makes one (MACH_MSG_TYPE_MAKE_SEND_ONCE) or moves one (MOVE_SEND_ONCE): made of a receive
// right (not of a set), or one of the process's moved in, which the caller keeps. Any other
// disposition is refused first, of a name or of none (MACH_SEND_INVALID_DEST). A null name is
// none, and one the space does not have is refused as such (KERN_INVALID_NAME, as measured
// natively on macOS 27.3). A dead name, or a dead name's right moved (which is given up), is a
// dead port to be told on, which the request refuses before anything else
// (KERN_INVALID_CAPABILITY, as measured natively on macOS 27.2, tests/kernel/mach/notifyrights.c).
func (p *Process) notifyRight(target, disposition uint32) (*port, int64) {
	r := p.names[target]
	switch {
	case disposition != makeSendOnce && disposition != moveSendOnce:
		return nil, sendInvalidDest
	case target == 0:
		return nil, 0
	case target == portDead:
		return nil, kernInvalidCapability
	case r == nil:
		return nil, kernInvalidName
	case disposition == moveSendOnce && !r.receive && r.port.dead && r.sends > 0:
		r.sends--
		p.forget(target)
		return nil, kernInvalidCapability
	case disposition == makeSendOnce:
		to := p.owned(target)
		if to == nil || to.set {
			return nil, kernInvalidRight
		}
		to.onces++
		return to, 0
	case !r.once:
		return nil, kernInvalidRight
	}
	return p.takeIn(target, moveSendOnce).port, 0
}

// requestNameNotification is a request of a name's death or of room to send to it: one slot
// per name for both (ipc_right_request_alloc), whose earlier right is handed back.
func (p *Process) requestNameNotification(name, id, sync uint32, to *port) (uint32, int64) {
	r := p.names[name]
	switch {
	case name == 0 || name == portDead:
		return 0, kernInvalidArg
	case r == nil:
		return 0, kernInvalidName
	case to != nil && r.port.set:
		return 0, kernInvalidRight
	case to != nil && r.port.dead && id == notifyDeadName:
		// A request on an already dead name fires only for send-possible (macOS 27.2.1).
		return 0, kernInvalidArg
	}
	var old uint32
	if r.deadName != nil {
		old = p.giveOut(carried{port: r.deadName, disposition: moveSendOnce}, nil)
	}
	r.deadName, r.sendPossible = to, 0
	switch {
	case to == nil:
	case r.port.dead:
		r.notifyDead(name)
	case id == notifySendPossible:
		if sync == 0 {
			r.sendPossible = portSPRequest | portSPDelayed
		} else if r.once || r.port.object != nil || r.port.memory != nil || !r.port.full(copySend) {
			r.deadName = nil
			notify(to, notifySendPossible, migCode(name).body)
		} else {
			r.armSend()
		}
	}
	return old, 0
}

func (r *right) notifyDeleted(name uint32) {
	if to := r.deadName; to != nil {
		r.deadName, r.sendPossible = nil, 0
		notify(to, notifyPortDeleted, migCode(name).body)
	}
}

func (r *right) notifyDead(name uint32) {
	to := r.deadName
	r.deadName, r.sendPossible = nil, 0
	if r.sends < 0xffff {
		r.sends++
	}
	notify(to, notifyDeadName, migCode(name).body)
}

func (r *right) armSend() {
	r.sendPossible = portSPRequest
	r.port.armedSend = true
}

// XNU calls ipc_port_spnotify at message copyout, even if a send-once
// message left the queue full. Raising the limit alone does not fire it.
func (q *port) notifySenders() {
	q.armedSend = false
	for _, p := range q.m.procs {
		name := p.named[q]
		r := p.names[name]
		if r == nil || r.port != q || r.sendPossible != portSPRequest {
			continue
		}
		to := r.deadName
		r.deadName, r.sendPossible = nil, 0
		notify(to, notifySendPossible, migCode(name).body)
	}
}
