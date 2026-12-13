package emulator

import "slices"

// IOServiceUserNotification (XNU IOUserClient.cpp) keeps a stack of
// pending matches. Only a next call that finds the stack empty arms it.
type ioWatch struct {
	target, notifier uint64 // kernel callback target and IONotifier
	self, to         *port
	kind             string
	match            []byte
	reference        [ioAsyncReferenceMax * 8]byte
	armed            bool
}

const ioMaxOutstanding = 1024 // IOServiceUserNotification::kMaxOutstanding

func (p *Process) addMatchingNotification(body []byte) (migReply, bool) {
	at, ok := descriptors(body, func(int, byte) {})
	if !ok || at != 40 || body[39] != 0 || body[38] != makeSend {
		return migCode(migBadArguments), true
	}
	r := ioReader{data: body, at: at + 8}
	kind := r.name()
	match := r.bytes(int(r.u32()))
	count := r.u32()
	if r.failed || count > ioAsyncReferenceMax {
		return migCode(migBadArguments), true
	}
	ref := r.bytes(int(count) * 8)
	if r.failed {
		return migCode(migBadArguments), true
	}
	d, valid := ioDictionary(match)
	if !valid {
		return migCode(ioReturnBadArgument), true
	}
	wake := p.names[le.Uint32(body[28:])]
	if wake == nil || !wake.receive || wake.port.dead {
		return migCode(migBadArguments), true
	}
	var found []ioFound
	switch kind {
	case "IOServicePublish", "IOServiceFirstPublish", "IOServiceMatched", "IOServiceFirstMatch":
		found = p.m.matching(p, match)
		if p.m.kext.matchingInstaller(d) != 0 {
			// XNU selects existing services by a different state bit for
			// each kind and delivers them during addMatchingNotification.
			found = slices.DeleteFunc(found, func(f ioFound) bool {
				_, isKext := f.(kextService)
				return isKext
			})
		}
	case "IOServiceTerminate", "IOServiceWillTerminate":
	default:
		return migReply{}, false
	}
	o := newIOIterator(p.m, found[:min(len(found), ioMaxOutstanding)])
	w := &ioWatch{kind: kind, match: slices.Clone(match), to: wake.port, self: &port{m: p.m, object: o}}
	copy(w.reference[:], ref)
	w.to.sends++
	w.to.made++
	o.watch = w
	p.m.ioWatches = append(p.m.ioWatches, o)
	if k := p.m.kext; k != nil {
		k.installMatch(o)
	}
	return migPort(p.sendRight(w.self)), true
}

func (o *ioIterator) notificationRequest(p *Process, id uint32, body []byte) (migReply, bool) {
	const class = "IOServiceUserNotification"
	switch id {
	case 2800:
		return migName(class), true
	case 2801:
		r := ioReader{data: body, at: 32}
		want := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		for c := class; c != ""; c = ioSuperclasses[c] {
			if c == want {
				return migData(le32(1)), true
			}
		}
		return migData(le32(0)), true
	case 2830:
		return migData(le32(3)), true
	case 2802:
		n := len(o.services)
		if n == 0 {
			o.watch.armed = true
			return migPort(0), true
		}
		item := o.services[n-1]
		o.services[n-1] = nil
		o.services = o.services[:n-1]
		adjustIterRef(o.m, item, -1)
		return item.found(p), true
	case 2803: // IOUserNotification::reset does nothing.
		return migCode(0), true
	case 2834:
		return migData(le32(1)), true
	}
	return ioIteratorMeta(p, id, body)
}

func (m *Machine) notifyResources(kind string) {
	for _, o := range m.ioWatches {
		if o.watch.kind != kind {
			continue
		}
		d, ok := ioDictionary(o.watch.match)
		if _, valid := matchJobClass(d); ok && valid && m.matchesResources(d) {
			o.enqueueMatch(ioResources{})
		}
	}
}

func (o *ioIterator) enqueueMatch(item ioFound) {
	if len(o.services) >= ioMaxOutstanding {
		return
	}
	adjustIterRef(o.m, item, 1)
	o.services = append(o.services, item)
	w := o.watch
	if !w.armed || len(o.services) != 1 {
		return
	}
	w.armed = false
	if w.to.dead {
		return
	}
	var typ uint32
	switch w.kind {
	case "IOServicePublish", "IOServiceFirstPublish":
		typ = 100
	case "IOServiceMatched", "IOServiceFirstMatch":
		typ = 101
	case "IOServiceTerminate", "IOServiceWillTerminate":
		typ = 102
	}
	// PingMsgUdata contains only the header and zero-padded reference.
	// The iterator travels as the reply right, not a body descriptor.
	data := header(copySend|moveSend<<8, uint32(32+len(w.reference)), 0, osNotificationMessageID)
	data = append(data, le32(0, typ)...)
	data = append(data, w.reference[:]...)
	w.self.sends++
	w.self.made++
	post(w.to, machMessage{data: data, reply: carried{port: w.self, disposition: moveSend}})
}
