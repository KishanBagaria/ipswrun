package emulator

const (
	machSendNotify = 0x80
	portDNRequest  = 0x80000000
	portSPRequest  = 0x40000000
	portSPDelayed  = 0x20000000
)

// notifyRight is the right to send once that a notification is asked to go to: made of a
// receive right (not of a set), or one of the process's moved in, which the caller keeps. A null
// name is none.
func (p *Process) notifyRight(target uint32, disposition uint64) (*port, int64) {
	if target == 0 {
		return nil, 0
	}
	switch disposition {
	case makeSendOnce:
		to := p.owned(target)
		if to == nil || to.set {
			return nil, kernInvalidRight
		}
		to.onces++
		return to, 0
	case moveSendOnce:
		if t := p.names[target]; t == nil || !t.once {
			return nil, kernInvalidRight
		}
		return p.takeIn(target, moveSendOnce).port, 0
	}
	return nil, kernInvalidValue
}

// ipc_right_request_alloc uses one slot per name for both requests.
// Replacing or cancelling returns the previous send-once right.
func (p *Process) requestNameNotification(a []uint64) int64 {
	name, target := uint32(a[1]), uint32(a[4])
	r := p.names[name]
	if name == 0 || name == portDead {
		return kernInvalidArg
	}
	if r == nil {
		return kernInvalidName
	}
	if target != 0 && r.port.set {
		return kernInvalidRight
	}
	to, kr := p.notifyRight(target, a[5])
	if kr != 0 {
		return kr
	}
	// A request on an already dead name fires only for send-possible.
	// The rejected request drops its send-once right (macOS 27.2.1).
	if to != nil && r.port.dead && a[2] == notifyDeadName {
		notify(to, notifySendOnce, nil)
		return kernInvalidArg
	}
	var old uint32
	if r.deadName != nil {
		old = p.giveOut(carried{port: r.deadName, disposition: moveSendOnce}, nil)
	}
	if a[6] != 0 {
		p.write(a[6], le32(old))
	}
	r.deadName, r.sendPossible = to, 0
	switch {
	case to == nil:
	case r.port.dead:
		r.notifyDead(name)
	case a[2] == notifySendPossible:
		if a[3] == 0 {
			r.sendPossible = portSPRequest | portSPDelayed
		} else if r.once || r.port.object != nil || r.port.memory != nil || !r.port.full(copySend) {
			r.deadName = nil
			notify(to, notifySendPossible, migCode(name).body)
		} else {
			r.armSend()
		}
	}
	return 0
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
