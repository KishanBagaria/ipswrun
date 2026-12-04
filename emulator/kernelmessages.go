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

// kernelTells queues a message from the kernel on a socket of its own.
func (p *Process) kernelTells(s *socket, data, from []byte) {
	room := routeRoom
	if s.events != nil {
		room = int(s.events.room)
	}
	if len(s.data)+len(data) > room {
		p.unimplemented("more from the kernel than a socket of its events or routes holds, of which what is lost was not measured", []uint64{uint64(len(s.data)), uint64(len(data))})
		return
	}
	s.kernel = append(s.kernel, datagram{data: data, from: from})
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
			if f != nil && f.kind == socketFD && (f.sock.events != nil || f.sock.route) && !seen[f.sock] {
				seen[f.sock] = true
				all = append(all, f.sock)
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
		if e := s.events; e != nil && (e.vendor == 0 || e.vendor == apple) && (e.class == 0 || e.class == class) && (e.subclass == 0 || e.subclass == subclass) {
			p.kernelTells(s, message, nil)
		}
	}
}

// routeMessage tells the routing sockets that take every family's messages or this one's.
func (p *Process) routeMessage(family uint32, message []byte) {
	for _, s := range p.kernelSockets() {
		if s.route && (s.family == 0 || s.family == family) {
			p.kernelTells(s, message, []byte{2, domainRoute})
		}
	}
}

// firstKernelMessage is how long the first message that waits is (SO_NREAD).
func (s *socket) firstKernelMessage() uint32 {
	if len(s.kernel) == 0 {
		return 0
	}
	return uint32(len(s.kernel[0].data))
}

// tryKernelMessage gives the first message that waits on an event or routing socket.
func (p *Process) tryKernelMessage(op *pipeOp) (int64, bool) {
	s := op.f.sock
	if len(s.kernel) == 0 {
		return 0, false
	}
	if op.flags&messageWaitAll != 0 {
		p.unimplemented("a receive that waits for all it asked for (MSG_WAITALL) of what the kernel tells on a socket of its own", nil)
		return -eNOSYS, true
	}
	m := s.kernel[0]
	n := min(uint64(len(m.data)), op.room)
	p.put(op, m.data[:n])
	op.done = int64(n)
	if n < uint64(len(m.data)) {
		op.marks |= messageShort
	}
	if m.from != nil {
		op.from, op.named = m.from, true
		if op.address != 0 && op.length != 0 && op.message == 0 { // recvfrom, as of a datagram (from the source)
			p.write(op.address, m.from[:min(len(m.from), int(p.u32(op.length)))])
			p.write(op.length, le32(uint32(len(m.from))))
		}
	}
	if op.flags&messagePeek == 0 {
		s.kernel = s.kernel[1:]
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
