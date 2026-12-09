package emulator

// Several messages in one call (sendmsg_x, recvmsg_x) and the end of a connection whose socket
// stays (disconnectx). As measured on macOS 27.2.1 (tests/kernel/sockets/manymsgs.c) and as the
// kernel's source has them (sendmsg_x, sendit_x, recvmsg_x and disconnectx in
// bsd/kern/uipc_syscalls.c, soreceive_m_list in uipc_socket.c, udp_disconnectx in
// bsd/netinet/udp_usrreq.c). Each message is a struct msghdr_x: a struct msghdr and after it
// how long what it holds is, which a receive says and a send leaves alone.

const (
	manyHeader   = 56      // a struct msghdr_x
	manyMost     = 1024    // UIO_MAXIOV: more messages than this are not asked for
	manyAtOnce   = 256     // kern.ipc.maxrecvmsgx: more than this are not received in one call
	messageNBIO  = 0x20000 // MSG_NBIO: not to wait, as the kernel asks of itself
	associateAny = 0       // SAE_ASSOCID_ANY
	associateAll = 0xffffffff
)

// messageList is the rest of a recvmsg_x whose first message had to be waited for: where its
// messages are described and how many there are.
type messageList struct {
	at    uint64
	count uint64
}

// datagramWaits says whether a datagram socket has a datagram to be received.
func datagramWaits(s *socket) bool {
	if u := s.udpProto(); u != nil {
		return len(u.waiting) > 0
	}
	d, ok := s.proto.(*datagrams)
	return ok && len(d.messages) > 0
}

// sendsAtOnce says whether a socket's list of messages is gathered whole before any of it is
// sent, which the kernel does for a datagram socket that is connected.
func sendsAtOnce(s *socket) bool {
	if u := s.udpProto(); u != nil {
		return u.connected
	}
	if d, ok := s.proto.(*datagrams); ok {
		return d.to != nil
	}
	return false
}

// sysSendmsgX is sendmsg_x(socket, messages, how many, how): each message sent as sendmsg
// sends it, and how many were. As measured: none is 0; a connected datagram socket's are all
// read before any is sent, so that one whose bytes are nowhere is EFAULT with nothing sent,
// and one after the first with no places for bytes ends the call with nothing sent and the
// number before it as the answer; a socket connected to nobody sends each to the address its
// message names. From the source, and not measured: after the first is sent, that the next
// would wait, is too long or has no places for bytes is no error, and the answer is how many
// went. One that would have to wait stops the run.
func sysSendmsgX(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	count := a[2]
	if count == 0 {
		return 0
	}
	// From the source and not measured but for MSG_OOB and MSG_EOR: a list sent at once is to
	// be asked for in no way but not to wait (sosend_list).
	if sendsAtOnce(f.sock) && a[3]&^(messageDontWait|messageNBIO) != 0 {
		return -eINVAL
	}
	if count > manyMost {
		p.unimplemented("sendmsg_x of more than 1024 messages", a)
		return -eNOSYS
	}
	valid := func(h messageHeader) bool { return int32(h.count) > 0 && h.count <= 1024 }
	if sendsAtOnce(f.sock) {
		for i := uint64(0); i < count; i++ {
			h := p.messageHeader(a[1] + manyHeader*i)
			switch {
			case !valid(h) && i == 0:
				return -eMSGSIZE
			case !valid(h):
				return int64(i)
			case h.name != 0 || h.beside != 0:
				p.unimplemented("sendmsg_x by a connected datagram socket to an address or with something beside the bytes", a)
				return -eNOSYS
			}
			p.readMessage(h)
		}
		// Whoever waits to receive is woken once all of them are there, and has them all.
		p.m.held = &[]uint64{}
		defer func() {
			held := *p.m.held
			p.m.held = nil
			for _, id := range held {
				p.m.streamChanged(id)
			}
		}()
	}
	// Treating MSG_NBIO from the caller as non-blocking is from the source (sosend) and not measured.
	waits, how := f.flags&flagNonblock == 0 && a[3]&(messageDontWait|messageNBIO) == 0, (a[3]&^messageNBIO)|messageDontWait
	if f.sock.udpProto() != nil { // which never waits to send, and is not asked not to
		how &^= messageDontWait
	}
	sent := int64(0)
	for i := uint64(0); i < count; i++ {
		at := a[1] + manyHeader*i
		h := p.messageHeader(at)
		r := int64(-eMSGSIZE)
		if valid(h) {
			size := uint64(0)
			for _, part := range p.stretches(h) {
				size += part.size
			}
			r = f.sock.proto.sendmsg(p, f, h, []uint64{a[0], at, how})
			if r >= 0 && uint64(r) < size {
				p.unimplemented("sendmsg_x of a message that is only partly sent", a)
				return -eNOSYS
			}
			if waits && (r == -eAGAIN || p.current.state == waiting) {
				p.unimplemented("sendmsg_x that has to wait", a)
				return -eNOSYS
			}
		}
		switch {
		case r == -eNOSYS:
			return r
		case r < 0 && sent > 0 && (r == -eAGAIN || r == -eMSGSIZE || r == -eNOBUFS || r == -eINTR):
			return sent
		case r < 0:
			return r
		}
		sent++
	}
	return sent
}

// sysRecvmsgX is recvmsg_x(socket, messages, how many, how): the datagrams that wait, one into
// each message, and how many there were. As measured: it waits for the first only, unless told
// not to (EAGAIN); each message is told how many bytes it was given and marked with nothing,
// cut short or not, and whom it was from where it has a place for that; no messages and more
// than 1024 are EINVAL, and so is any way of asking but not to wait. From the source and not
// measured: no more than 256 are received at once. Not done, and stopping: a socket that is
// not of datagrams (a stream's bytes all go into the first message, as measured of what fits
// there), a message with no places for bytes or with a place for what comes beside them, which
// the kernel finds only after it has taken the datagrams.
func sysRecvmsgX(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	count, flags := a[2], a[3]
	switch {
	case count == 0 || count > manyMost:
		return -eINVAL
	case flags&^(messageDontWait|messageNBIO) != 0:
		return -eINVAL
	}
	if _, ok := f.sock.proto.(*datagrams); !ok && f.sock.udpProto() == nil {
		p.unimplemented("recvmsg_x of a socket that is not of datagrams", a)
		return -eNOSYS
	}
	count = min(count, manyAtOnce) // limit(unmeasured): the most at once is from the source (somaxrecvmsgx)
	if !p.readableAll(a[1], manyHeader*count) {
		p.unimplemented("recvmsg_x with messages that are not all there", a)
		return -eNOSYS
	}
	if flags != 0 {
		flags = messageDontWait
	}
	op, ok := p.listMessage(f, a[1], flags)
	if !ok {
		return -eNOSYS
	}
	r := p.socketReceiveInto(f, op)
	if p.current.state == waiting && p.current.pipeOp == op {
		op.list = &messageList{at: a[1], count: count}
		return 0
	}
	op.list = &messageList{at: a[1], count: count}
	return p.receivedList(op, r)
}

// listMessage is the receive of one message of a list, or that it is one not done here.
func (p *Process) listMessage(f *socketFD, at, flags uint64) (*pipeOp, bool) {
	h := p.messageHeader(at)
	valid, room := int32(h.count) > 0 && h.count <= 1024 && h.beside == 0 && (h.name == 0 || h.nameSize != 0), uint64(0)
	var into []stretch
	if valid {
		into = p.stretches(h)
		for _, part := range into {
			room += part.size
		}
	}
	if !valid || room == 0 {
		p.unimplemented("recvmsg_x with a message of no room for bytes, with a place for what comes beside them, or with a place of no length for a name", []uint64{at})
		return nil, false
	}
	return &pipeOp{f: f, into: into, flags: flags, message: at}, true
}

// receivedList ends a recvmsg_x whose first message was given r bytes: that message is told
// so, and the rest are given what waits, none of them waiting for more.
func (p *Process) receivedList(op *pipeOp, r int64) (got int64) {
	if r < 0 {
		return r
	}
	// It may be the sender's call that this is the end of: memory of the receiver's that is
	// not there is the receiver's EFAULT, as it is of a receive that did not wait.
	prev := p.checkProt
	p.checkProt = true
	defer func() {
		p.checkProt = prev
		if rec := recover(); rec != nil {
			if _, isFault := rec.(fault); !isFault {
				panic(rec)
			}
			got = -eFAULT
		}
	}()
	f, list := op.f.(*socketFD), op.list
	for got := uint64(0); ; {
		at := list.at + manyHeader*got
		p.write(at+44, le32(0))
		p.write(at+48, le64(uint64(r)))
		if got++; got == list.count {
			return int64(got)
		}
		if !datagramWaits(f.sock) { // what has gone wrong meanwhile is left for the next call: from the source
			return int64(got)
		}
		next, ok := p.listMessage(f, at+manyHeader, messageDontWait)
		if !ok {
			return -eNOSYS
		}
		switch r = p.socketReceiveInto(f, next); {
		case r == -eAGAIN:
			return int64(got)
		case r < 0:
			p.unimplemented("recvmsg_x that fails after its first message", []uint64{uint64(-r)})
			return -eNOSYS
		}
	}
}

// sysDisconnectx is disconnectx(socket, which association, which connection). As measured: a
// connected UDP socket is connected no more and may be connected again, whichever connection
// is named; one connected to nobody is ENOTCONN; an association that is neither any nor all is
// EINVAL; a local socket is EOPNOTSUPP. A TCP socket answers 0 whether it is connected,
// listens or was never connected, as measured, and what it is after is not, so it stops.
func sysDisconnectx(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	s := f.sock
	switch u := s.udpProto(); {
	case u != nil && a[1] != associateAny && a[1] != associateAll:
		return -eINVAL
	case u != nil && !u.connected:
		return -eNOTCONN
	case u != nil && (u.host != nil || u.six):
		p.udpStops(s, "disconnectx of one of the newer domain, or connected beyond the machine", a)
		return -eNOSYS
	case u != nil:
		// At every address from then on, as one is that connect has disconnected.
		u.connected, u.any, u.mapped, u.distant = false, true, false, nil
		return 0
	}
	if _, ok := s.proto.(*datagrams); ok || s.local() != nil {
		return -eOPNOTSUPP
	}
	p.unimplemented("disconnectx of a socket that is not UDP's or local", a)
	return -eNOSYS
}
