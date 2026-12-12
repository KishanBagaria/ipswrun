package emulator

// What the kernel tells programs of on its own sockets when an address is given to an
// interface: an event on the event sockets that asked for its kind, and messages on the
// routing sockets. As measured as root in a virtual machine of macOS 27.2 (scratchpad probes
// aif.c and aif2.c) and as the kernel's source has it (inctl_ifaddr in bsd/netinet/in.c,
// kev_post_msg in bsd/kern/kern_event.c, raw_input in bsd/net/raw_usrreq.c).
//
// A message is received whole or cut short with the rest of it lost and said to be
// (MSG_TRUNC), and a look leaves it (MSG_PEEK). An event comes from nobody; a routing message
// from the two bytes of the routing domain's address. How many bytes wait is the messages'
// own to a kqueue and, on an event socket, to FIONREAD; a routing socket's FIONREAD counts
// the two bytes of each sender too; SO_NREAD is the first message's.

// kernelQueue holds queued kernel datagrams shared by event and routing sockets.
type kernelQueue struct {
	messages []datagram
}

func (k *kernelQueue) kernelQ() *kernelQueue { return k }

func (k *kernelQueue) close(p *Process, s *socket, _ bool) {
	s.closePair(p)
}

func (k *kernelQueue) receive(p *Process, f *socketFD, op *pipeOp) int64 {
	flags := op.flags
	waits := f.flags&flagNonblock == 0 && flags&messageDontWait == 0
	if flags&^(messagePeek|messageWaitAll|messageDontWait) != 0 ||
		flags&messageWaitAll != 0 && (flags&messagePeek != 0 || !waits) {
		p.unimplemented("a receive from a socket asked for in a way that was not measured", []uint64{flags})
		return -eNOSYS
	}
	return p.receiveOp(op, waits)
}

func (k *kernelQueue) tryReceive(p *Process, op *pipeOp) (int64, bool) {
	return p.tryKernelMessage(op, k)
}

func (*kernelQueue) ready(s *socket, sending bool) bool {
	if sending {
		return s.cantSend || socketSize >= socketLeast
	}
	return len(s.data) > 0 || s.cantReceive
}

func (*kernelQueue) filtered(s *socket, filter int16, least int64) (int64, bool, int64, bool) {
	if filter == filterRead {
		return int64(len(s.data)), s.cantReceive, least, true
	}
	return int64(socketSize), s.cantSend, int64(socketLeast), true
}

// firstKernelMessage is how long the first message that waits is (SO_NREAD).
func (k *kernelQueue) firstKernelMessage() uint32 {
	if len(k.messages) == 0 {
		return 0
	}
	return uint32(len(k.messages[0].data))
}

// eventFilter is which of the kernel's events a program wants: a vendor's, of a class and a
// subclass, each any if 0 (and the vendor any if all ones, as it is at first).
type eventFilter struct {
	vendor, class, subclass uint32
	room                    uint32 // how much it holds of what has not been read (SO_RCVBUF): 32768 at first, as measured
}

// eventSock is a PF_SYSTEM RAW SYSPROTO_EVENT socket.
type eventSock struct {
	baseProto
	kernelQueue
	eventFilter
}

func (e *eventSock) kernelRoom() int { return int(e.room) }

// XNU's event_usrreqs supplies only attach, detach, control and
// soreceive. The default protocol operations return EOPNOTSUPP after
// the socket layer's own checks (tests/kernel/sockets/eventops.c).
const eventSendRoom = 4096 // KEV_SNDSPACE

func (*eventSock) bind(p *Process, _ *socket, a []uint64) int64 {
	if a[1] == 0 {
		return -eDESTADDRREQ
	}
	if errno := streamDestination(p, a[1], uint32(a[2])); errno != 0 {
		return errno
	}
	return -eOPNOTSUPP
}

func (*eventSock) listen(*Process, *socket, []uint64) int64 { return -eOPNOTSUPP }

func (*eventSock) connect(p *Process, _ *socketFD, a []uint64) int64 {
	// getsockaddr_s rejects a null address directly. Longer addresses
	// use getsockaddr, which checks the maximum before copyin.
	if a[1] == 0 {
		switch n := uint32(a[2]); {
		case n <= 128:
			return -eINVAL
		case n > mostOfAddress:
			return -eNAMETOOLONG
		default:
			return -eFAULT
		}
	}
	if errno := streamDestination(p, a[1], uint32(a[2])); errno != 0 {
		return errno
	}
	return -eOPNOTSUPP
}

func (*eventSock) send(*Process, *socketFD, []byte, uint64, bool) int64 { return -eOPNOTSUPP }

func (*eventSock) sendto(p *Process, _ *socketFD, a []uint64) int64 {
	if a[3]&messageSkipFilter != 0 {
		return -ePERM
	}
	if errno := streamDestination(p, a[4], uint32(a[5])); errno != 0 {
		return errno
	}
	return -eOPNOTSUPP
}

func (*eventSock) sendmsg(p *Process, _ *socketFD, h messageHeader, a []uint64) int64 {
	if a[2]&messageSkipFilter != 0 {
		return -ePERM
	}
	if errno := streamDestination(p, h.name, h.nameSize); errno != 0 {
		return errno
	}
	if h.beside != 0 {
		// sockargs reserves twice the control payload on LP64.
		if h.room < besideHeader || h.room > besideHeader+(clusterSize-besideHeader)/2 {
			return -eINVAL
		}
		if !p.readableAll(h.beside, uint64(h.room)) {
			return -eFAULT
		}
	}
	return -eOPNOTSUPP
}

func (*eventSock) shutdown(_ *Process, _ *socket, a []uint64) int64 {
	if uint32(a[1]) > 2 {
		return -eINVAL
	}
	return -eNOTCONN
}

func (*eventSock) recvfrom(p *Process, f *socketFD, a []uint64) int64 {
	return recvfromWithAddr(p, f, a)
}

func (e *eventSock) receive(p *Process, f *socketFD, op *pipeOp) int64 {
	if op.flags&messageOOB != 0 {
		return -eOPNOTSUPP
	}
	// limit(unmeasured): XNU's PR_ATOMIC keeps MSG_WAITALL and MSG_WAITSTREAM within one event. Only the empty queue was measured with these flags.
	// Even an empty receive returns the source length and recvmsg flags.
	for _, part := range op.into {
		if part.size != 0 {
			waits := f.flags&flagNonblock == 0 && op.flags&(messageDontWait|messageNBIO) == 0
			return p.receiveOp(op, waits)
		}
	}
	if r, ok := p.tryKernelMessage(op, &e.kernelQueue); ok {
		return r
	}
	if op.address != 0 && op.length != 0 {
		p.write(op.length, le32(0))
	}
	return p.received(op)
}

func (e *eventSock) filtered(s *socket, filter int16, least int64) (int64, bool, int64, bool) {
	if filter == filterWrite {
		return eventSendRoom, false, socketLeast, true
	}
	return e.kernelQueue.filtered(s, filter, least)
}

func (e *eventSock) getsockopt(p *Process, f *socketFD, a []uint64) int64 {
	if a[1] != levelSocket {
		p.unimplemented("getsockopt of an option that was not measured", a)
		return -eNOSYS
	}
	var value uint32
	switch a[2] {
	case optionType:
		value = socketRaw
	case optionSendSize:
		value = eventSendRoom
	case optionSendLeast:
		value = socketLeast
	case optionReceiveLeast:
		value = 1
	case optionToSend, optionError:
		value = 0 // no outgoing queue or asynchronous connection errors
	case optionNoSignal:
		value = uint32(truth(f.noSigpipe))
	case optionDatagramCount:
		value = uint32(len(e.messages))
	case 2: // SO_ACCEPTCONN
		return -eNOPROTOOPT
	case optionReceiveSize:
		value = e.room
	case optionToRead: // the first event that waits, as measured of none and of one
		value = e.firstKernelMessage()
	default:
		p.unimplemented("getsockopt of an unmeasured event socket option", a)
		return -eNOSYS
	}
	return p.writeSockOptU32(a, value)
}

func (e *eventSock) setsockopt(p *Process, f *socketFD, a []uint64) int64 {
	if f.sock.cantSend && f.sock.cantReceive {
		return -eINVAL
	}
	if a[1] != levelSocket || a[2] != optionReceiveSize {
		p.unimplemented("setsockopt of the kernel's event socket other than what it holds", a)
		return -eNOSYS
	}
	room, errno := p.localBufferSize(a, int(e.room))
	if errno != 0 {
		return errno
	}
	e.room = uint32(room)
	return 0
}

func (*eventSock) getsockname(p *Process, _ *socket, a []uint64) int64 {
	if !p.readableAll(a[2], 4) {
		return -eFAULT
	}
	return -eOPNOTSUPP
}

func (*eventSock) getpeername(*Process, *socket, []uint64) int64 { return -eNOTCONN }

// ioctl is what is asked of an event socket by ioctl: the filter set and read back, as the
// kernel's source has them and as measured, and ENOTSUP for an event request there is not. Stopping,
// not having been measured: the number of the last event, and a vendor's number by its name.
func (e *eventSock) ioctl(p *Process, f *socketFD, a []uint64) int64 {
	s := f.sock
	switch uint32(a[1]) {
	case ioctlNonblocking: // of any socket: whether it waits, as its flags then say
		f.setNonblock(p, a[2])
		return 0
	case ioctlAvailable: // the bytes of the events that wait, as measured of none and of one
		p.write(a[2], le32(uint32(len(s.data))))
		return 0
	case ioctlEventFilter:
		b := p.read(a[2], 12)
		e.vendor, e.class, e.subclass = le.Uint32(b), le.Uint32(b[4:]), le.Uint32(b[8:])
		return 0
	case ioctlEventWanted:
		p.write(a[2], le32(e.vendor, e.class, e.subclass))
		return 0
	case ioctlEventID:
		if p.m.eventID != 0 { // the last one's number, as measured after one; before any it stops
			p.write(a[2], le32(p.m.eventID))
			return 0
		}
		fallthrough
	case ioctlEventVendor:
		p.unimplemented("ioctl of the kernel's event socket that was not measured", a)
		return -eNOSYS
	}
	if uint32(a[1])>>8&0xFF != 'e' { // one of a socket's own, which the socket and not its protocol answers
		p.unimplemented("ioctl of the kernel's event socket that was not measured", a)
		return -eNOSYS
	}
	if request := uint32(a[1]); request&0x80000000 != 0 && request>>16&0x1FFF != 0 {
		p.read(a[2], uint64(request>>16&0x1FFF)) // what it gives is read first, by the source: EFAULT of nowhere
	}
	return -eNOTSUP // an event request there is not, as the source has it and as measured of one
}

// kernelTells queues a message from the kernel on a socket of its own.
func (p *Process) kernelTells(s *socket, data, from []byte) {
	km := s.proto.(kernelMessager)
	k := km.kernelQ()
	room := km.kernelRoom()
	if len(s.data)+len(data) > room {
		p.unimplemented("more from the kernel than a socket of its events or routes holds, of which what is lost was not measured", []uint64{uint64(len(s.data)), uint64(len(data))})
		return
	}
	k.messages = append(k.messages, datagram{data: data, from: from})
	s.data = append(s.data, data...)
	s.tell(true, false)
	p.socketChanged(s)
}

// kernelSockets are the event and routing sockets that are open, each once.
func (p *Process) kernelSockets() []*socket {
	var all []*socket
	seen := map[*socket]bool{}
	for _, q := range p.m.procs {
		for _, f := range q.fds {
			if sf, ok := f.(*socketFD); ok && !seen[sf.sock] {
				if _, ok := sf.sock.proto.(kernelMessager); ok {
					seen[sf.sock] = true
					all = append(all, sf.sock)
				}
			}
		}
	}
	return all
}

// kernelEvent tells the event sockets that asked for events of this vendor's class and
// subclass, any of which may be 0 for all (a socket that has not said what it wants is told
// nothing, as measured). The events are numbered as they happen; a Mac's kernel has told of
// hundreds by the time a program runs, where the first here is 1.
func (p *Process) kernelEvent(class, subclass, code uint32, data []byte) {
	const apple = 1 // KEV_VENDOR_APPLE
	p.m.eventID++
	message := append(le32(uint32(24+len(data)), apple, class, subclass, p.m.eventID, code), data...)
	for _, s := range p.kernelSockets() {
		if e, ok := s.proto.(*eventSock); ok && (e.vendor == 0 || e.vendor == apple) && (e.class == 0 || e.class == class) && (e.subclass == 0 || e.subclass == subclass) {
			p.kernelTells(s, message, nil)
		}
	}
}

// routeMessage tells the routing sockets that take every family's messages or this one's.
func (p *Process) routeMessage(family uint32, message []byte) {
	for _, s := range p.kernelSockets() {
		if r, ok := s.proto.(*routeSock); ok && (r.family == 0 || r.family == family) {
			p.kernelTells(s, message, []byte{2, domainRoute})
		}
	}
}

// tryKernelMessage gives the first message that waits on an event or routing socket.
func (p *Process) tryKernelMessage(op *pipeOp, k *kernelQueue) (int64, bool) {
	s := op.f.(*socketFD).sock
	if len(k.messages) == 0 {
		return 0, false
	}
	if _, event := s.proto.(*eventSock); !event && op.flags&messageWaitAll != 0 {
		p.unimplemented("a receive that waits for all it asked for (MSG_WAITALL) of what the kernel tells on a socket of its own", nil)
		return -eNOSYS, true
	}
	m := k.messages[0]
	n := min(uint64(len(m.data)), op.room)
	p.put(op, m.data[:n])
	op.done = int64(n)
	if n < uint64(len(m.data)) {
		op.marks |= messageShort
	}
	if m.from == nil && op.address != 0 && op.length != 0 {
		p.write(op.length, le32(0))
	}
	if m.from != nil {
		op.from, op.named = m.from, true
		if op.address != 0 && op.length != 0 && op.message == 0 { // recvfrom, as of a datagram (from the source)
			p.write(op.address, m.from[:min(len(m.from), int(p.u32(op.length)))])
			p.write(op.length, le32(uint32(len(m.from))))
		}
	}
	if op.flags&messagePeek == 0 {
		k.messages = k.messages[1:]
		s.data = s.data[len(m.data):]
		p.socketChanged(s)
	}
	return p.received(op), true
}

// loopbackAddressAgain is root giving the loopback the address it has (SIOCAIFADDR of lo0 and
// 127.0.0.1, as configd does when it starts): nothing changes, and the kernel tells of it. An
// event says the address changed (KEV_INET_CHANGED_ADDR, with the interface, the address and
// its nets). Where a mask is given, the address's route is taken away and put back, of which
// four routing messages tell: the route gone, the address gone, the address there, the route
// there. Without a mask there is only the event.
func (p *Process) loopbackAddressAgain(masked bool) {
	if masked {
		local := []byte{16, 2, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0} // 127.0.0.1 as an address of the Internet
		route := func(kind byte, flags uint32) []byte {                    // struct rt_msghdr of version 5, interface 1, with where it leads and by what
			m := append([]byte{124, 0, 5, kind, 1, 0, 0, 0}, le32(flags, 3)...)
			m = append(m, make([]byte, 92-len(m))...)
			return append(append(m, local...), local...)
		}
		address := func(kind byte, flags uint32) []byte { // struct ifa_msghdr: the mask, the interface, the address and where it sends to all
			m := append([]byte{80, 0, 5, kind}, le32(0xb4, flags)...)
			m = append(m, 1, 0, 0, 0, 0, 0, 0, 0)                                              // interface 1, metric 0
			m = append(m, 5, 2, 0, 0, 255, 0, 0, 0)                                            // the mask, as short as it is
			m = append(m, 20, 18, 1, 0, 24, 3, 0, 0, 'l', 'o', '0', 0, 0, 0, 0, 0, 0, 0, 0, 0) // lo0 as a link
			return append(append(m, local...), local...)
		}
		const inet = 2
		p.routeMessage(inet, route(2, 0x02200004)) // RTM_DELETE
		p.routeMessage(inet, address(13, 1))       // RTM_DELADDR
		p.routeMessage(inet, address(12, 0))       // RTM_NEWADDR
		p.routeMessage(inet, route(1, 0x00200005)) // RTM_ADD
	}
	// struct kev_in_data: the interface's family, unit and name, then the address, its net and
	// mask, its subnet and mask, where it sends to all (nowhere) and its other end (itself).
	data := append(le32(1, 0), 'l', 'o', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	data = append(data, 127, 0, 0, 1)
	data = append(data, le32(0x7f000000, 0xff000000, 0x7f000000, 0xff000000, 0)...)
	data = append(data, 127, 0, 0, 1)
	const network, inetEvents, changedAddress = 1, 1, 2
	p.kernelEvent(network, inetEvents, changedAddress, data)
}
