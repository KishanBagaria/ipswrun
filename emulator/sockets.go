package emulator

import (
	"fmt"
	"slices"
	"syscall"
	"time"
)

// A pair of connected sockets (socketpair) is two descriptors with bytes in the kernel between
// them each way: what is sent into one waits to be received from the other. A receiver with
// nothing to receive waits for a sender, and a sender with no room for a receiver, as with a
// pipe, and either can say that it will send no more. What a Mac's kernel does was measured with
// tests/kernel/sockets/socketpair.c, for a pair of stream sockets of the local domain. The other
// kinds of socket are in localsockets.go, datagrams.go, tcp.go, udp.go and control.go.

const (
	socketSize  = 8192 // what waits to be received at most (SO_SNDBUF and SO_RCVBUF)
	socketLeast = 2048 // the room there has to be before part of what is sent is taken (SO_SNDLOWAT)

	domainLocal    = 1 // AF_UNIX
	domainInternet = 2 // AF_INET
	socketStream   = 1 // SOCK_STREAM

	// How a send or a receive is asked for.
	messagePeek     = 0x2     // MSG_PEEK: what is received stays to be received
	messageWaitAll  = 0x40    // MSG_WAITALL: not less than was asked for, while more can come
	messageDontWait = 0x80    // MSG_DONTWAIT
	messageNoSignal = 0x80000 // MSG_NOSIGNAL

	levelSocket = 0xFFFF // SOL_SOCKET

	eNOTSOCK   = 38
	eNOTCONN   = 57
	eOPNOTSUPP = 102
)

// socketPair is what the two sockets of a pair have in common.
type socketPair struct {
	id      uint64 // among the pipes' (see Machine.pipes): what a thread that waits on either waits on
	changes uint64 // how often something has happened to either
}

type socket struct {
	pair *socketPair
	peer *socket
	data []byte // what was sent to it and waits to be received
	// What it can no longer do: send, since it said so or the other has gone, and receive
	// more than is there already, since the other said so or has gone.
	cantSend, cantReceive bool
	second                bool // of the two, the one made second
	optionsWhenShut       bool // options may be set on it after it was shut down (SO_NP_EXTENSIONS)
	// events, of the socket the kernel tells a program of its events on, is which it wants
	// (see sysSocket): such a socket has for its other end one that never sends and never goes.
	events *eventFilter
	// least is the room there has to be before part of what is sent is taken and before the
	// socket is said to be one that can be written (SO_SNDLOWAT), where it was set.
	least int
	// How much it sends before the other has received any, and how much it says it takes, if
	// they were set (SO_SNDBUF, SO_RCVBUF): socketSize otherwise.
	sends, takes int
	// Of a socket made by socket() and not as one of a pair (see localsockets.go): that it is
	// connected to no other yet, the address it was bound to as it was given, and, of one
	// that listens, for how many and the ends made for those who connected and were not yet
	// accepted.
	// rights are the descriptors that came with what waits to be received, each where the
	// message it came with starts (see messages.go).
	rights []*rights
	// datagram, of a datagram socket, is what it has that a stream socket has not (see
	// datagrams.go).
	datagram  *datagrams
	route     bool         // a routing socket (see routesocket.go)
	family    uint32       // of a routing socket: the one family it is told of, or 0 for all (its protocol)
	kernel    []datagram   // of a socket the kernel tells things on: its messages that wait, which data holds end to end (see kernelmessages.go)
	tcp       *tcp         // of a TCP socket (see tcp.go), which answers for itself in everything
	control   *kernControl // of a control socket (see control.go), which does too
	udp       *udp         // of a datagram socket of the Internet (see udp.go), of which little is there
	icmp      *icmp        // of an unprivileged ICMP/ICMPv6 datagram socket (see icmp.go)
	dns       *dnsConn     // virtual /var/run/mDNSResponder server end under --network (see dns.go)
	defunct   bool         // SO_DEFUNCTOK was set
	reuse     bool         // SO_REUSEADDR was set on a local socket
	reusePort bool         // and SO_REUSEPORT
	// Of a local stream socket (see peerCredentials): who the other end was when the two were
	// connected, and, of one that listens, who told it to.
	peerCred, listenCred []byte
	// lastPID is the process that last used it (see peerPID), and gone that it was closed.
	lastPID uint32
	gone    bool
	// told is how often something has happened that a kqueue watching for what is new is
	// told of: to read, and to write (see fd.told).
	told      [2]uint64
	lone      bool
	name      []byte
	bound     bool // the name is its own, and not that of the one that accepted it
	listening bool
	backlog   int
	pending   []*socket
}

// sendLeast is that room: what was set, or what a socket has at first.
func (s *socket) sendLeast() int {
	if s.least != 0 {
		return s.least
	}
	return socketLeast
}

// size is one of a socket's two sizes: what it was set to, or what a socket is made with.
func (s *socket) size(set int) int {
	if set != 0 {
		return set
	}
	return socketSize
}

// space is how much can be sent from a socket before the other has received any: as much as
// the sender's own size for sending, whatever the other's for receiving, as measured.
// What came beside the bytes takes room too until it is received, as measured: a descriptor
// sent with all a socket holds leaves 16 bytes unsent.
func (s *socket) space() int {
	room := s.size(s.sends) - len(s.peer.data)
	for _, r := range s.peer.rights {
		room -= r.size
	}
	return room
}

// eventFilter is which of the kernel's events a program wants: a vendor's, of a class and a
// subclass, each any if 0 (and the vendor any if all ones, as it is at first).
type eventFilter struct {
	vendor, class, subclass uint32
	room                    uint32 // how much it holds of what has not been read (SO_RCVBUF): 32768 at first, as measured
}

const (
	domainSystem   = 32 // PF_SYSTEM
	socketRaw      = 3
	socketDatagram = 2 // SOCK_DGRAM
	protocolEvent  = 1 // SYSPROTO_EVENT

	ePROTOTYPE      = 41
	ePROTONOSUPPORT = 43

	// What is asked of an event socket by ioctl ('e', with a 32-bit number or a filter of 12 bytes).
	ioctlEventID     = 0x40046501 // SIOCGKEVID
	ioctlEventFilter = 0x800c6502 // SIOCSKEVFILT
	ioctlEventWanted = 0x400c6503 // SIOCGKEVFILT
	ioctlEventVendor = 0xc0cc6504 // SIOCGKEVVENDOR
	ioctlNonblocking = 0x8004667e // FIONBIO
)

// sysSocket is socket(domain, type, protocol). The network is the machine itself, but for TCP in
// a run that was given more (see outbound.go), and a socket of a kind that is not here is
// refused (EACCES), which a program takes as a machine that lets it reach nobody. The kernel's
// own socket is another matter: on one of the system's
// domain, raw, of the events protocol, the kernel tells a program what happens to the machine (a
// network interface coming up, a volume mounted), and configd, which opens one as it starts, has
// no way on without it. It is given as measured on macOS 27.2.1 (tests/kernel/sockets/kernevents.c): a
// program may say which events it wants and is told back, and nothing is ever there to read, as
// nothing of the kind happens here. A stream of that protocol is EPROTOTYPE and a protocol there
// is not EPROTONOSUPPORT, as measured; any other socket of the system's domain (a control
// socket, by which a program talks to an extension of the kernel) stops the run.
func sysSocket(p *Process, a []uint64) int64 {
	domain, kind, protocol := uint64(int64(int32(a[0]))), uint64(int64(int32(a[1]))), uint64(int64(int32(a[2])))
	switch {
	case domain == domainLocal && kind == socketStream && protocol == 0:
		return p.localSocket(false)
	case domain == domainLocal && kind == socketDatagram && protocol == 0:
		return p.localSocket(true)
	case domain == domainInternet && kind == socketStream && (protocol == 0 || protocol == levelTCP): // TCP (see tcp.go)
		return p.tcpSocket(false)
	case domain == domainSix && kind == socketStream && (protocol == 0 || protocol == levelTCP): // and by the newer domain, to ::1
		return p.tcpSocket(true)
	case domain == domainLocal: // no other kind of local socket, and no protocol of its own (measured: kinds 0 to 8, protocols 1 to 20, 255, 256)
		return -ePROTONOSUPPORT
	case domain == domainInternet && kind == socketStream && slices.Contains([]uint64{1, 2, 4, 17, 41, 47, 50, 51, 255}, protocol): // a protocol there is, and no stream's
		return -ePROTOTYPE
	case domain == domainSix && kind == socketStream && slices.Contains([]uint64{4, 17, 41, 43, 44, 50, 51, 58, 60, 255}, protocol):
		return -ePROTOTYPE
	case (domain == domainInternet || domain == domainSix) && kind == socketStream: // one there is not (every protocol from 0 to 260 was measured, of both domains)
		return -ePROTONOSUPPORT
	case (domain == domainInternet || domain == domainSix) && kind == socketDatagram: // UDP, of which only the socket is there (see udp.go)
		return p.udpSocket(domain == domainSix, a)
	case (domain == domainInternet || domain == domainSix) && kind == socketRaw && p.uid != 0: // whatever the protocol: as measured of one who is not root
		return -ePERM
	case (domain == domainInternet || domain == domainSix) && protocol == 0 && kind != socketRaw: // a kind of socket there is not (measured: 0, 4 to 10, 77, 258, 65538)
		return -ePROTONOSUPPORT
	case domain != domainSystem:
		// Match real macOS 27.2.1 socket() domain/type answers across 0..45 and out-of-range
		// domains: nonexistent domains answer EAFNOSUPPORT; registered non-emulated Darwin
		// domains answer their measured protocol/permission/device errors or stop when real
		// macOS would open a socket.
		switch domain {
		case 17: // PF_ROUTE
			if kind == socketStream || kind == socketDatagram {
				return -ePROTONOSUPPORT
			}
			return p.routeSocket(uint32(a[2]))
		case 27, 29: // PF_NDRV, PF_KEY
			if kind == socketStream || kind == socketDatagram {
				return -ePROTONOSUPPORT
			}
			if kind == socketRaw && p.uid != 0 {
				return -ePERM
			}
			p.unimplemented("PF_NDRV/PF_KEY socket", a)
			return -eNOSYS
		case 34: // PF_PPP / PF_NATM
			if kind == socketStream {
				return -ePROTONOSUPPORT
			}
			p.unimplemented("domain 34 socket", a)
			return -eNOSYS
		case 39: // PF_MULTIPATH
			if kind == socketDatagram || kind == socketRaw {
				return -ePROTONOSUPPORT
			}
			p.unimplemented("PF_MULTIPATH socket", a)
			return -eNOSYS
		case 40: // PF_VSOCK
			if kind == socketStream {
				return -eNODEV
			}
			return -ePROTONOSUPPORT
		}
		return -eAFNOSUPPORT
	case kind == socketStream && protocol == protocolEvent:
		return -ePROTOTYPE
	case kind == socketRaw && protocol == 77:
		return -ePROTONOSUPPORT
	case kind == socketDatagram && protocol == protocolControl: // by which a program talks to a part of the kernel (see control.go)
		return p.controlSocket()
	case kind == socketRaw && protocol == protocolControl: // as measured
		return -ePROTOTYPE
	case kind != socketRaw || protocol != protocolEvent:
		p.unimplemented("a socket of the system's domain other than the one for the kernel's events", a)
		return -eNOSYS
	case p.full():
		return -eMFILE
	}
	p.m.pipes++
	pair := &socketPair{id: p.m.pipes}
	one, never := &socket{pair: pair, events: &eventFilter{vendor: ^uint32(0), room: 32768}}, &socket{pair: pair, second: true}
	one.peer, never.peer = never, one
	const readWrite = 2 // O_RDWR
	one.lastPID = p.pid
	return int64(p.newFD(&fd{kind: socketFD, sock: one, flags: readWrite, refs: 1}))
}

// eventIoctl is what is asked of an event socket by ioctl: the filter set and read back, as the
// kernel's source has them and as measured, and ENOTSUP for an event request there is not. Stopping,
// not having been measured: the number of the last event, and a vendor's number by its name.
func (p *Process) eventIoctl(f *fd, a []uint64) int64 {
	s := f.sock
	switch uint32(a[1]) {
	case ioctlNonblocking: // of any socket: whether it waits, as its flags then say
		if p.u32(a[2]) != 0 {
			f.flags |= flagNonblock
		} else {
			f.flags &^= flagNonblock
		}
		return 0
	case ioctlAvailable: // the bytes of the events that wait, as measured of none and of one
		p.write(a[2], le32(uint32(len(s.data))))
		return 0
	case ioctlEventFilter:
		b := p.read(a[2], 12)
		s.events.vendor, s.events.class, s.events.subclass = le.Uint32(b), le.Uint32(b[4:]), le.Uint32(b[8:])
		return 0
	case ioctlEventWanted:
		p.write(a[2], le32(s.events.vendor, s.events.class, s.events.subclass))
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

// sysSocketpair is socketpair(domain, type, protocol, where the two descriptors go).
func sysSocketpair(p *Process, a []uint64) int64 {
	domain, kind, protocol := uint64(int64(int32(a[0]))), uint64(int64(int32(a[1]))), uint64(int64(int32(a[2])))
	switch {
	case (domain == domainInternet || domain == domainSix) && kind == socketRaw && protocol == 0 && p.uid != 0: // as measured of one who is not root
		return -ePERM
	case domain == domainInternet, domain == domainSix && kind == socketDatagram && protocol == 0: // as measured
		return -eOPNOTSUPP
	case domain != domainLocal || kind != socketStream && kind != socketDatagram || protocol != 0:
		p.unimplemented("socketpair of anything but stream or datagram sockets of the local domain", a)
		return -eNOSYS
	case p.allocFD(p.allocFD(0)+1) >= p.fdLimit():
		return -eMFILE
	}
	if kind == socketDatagram {
		return p.datagramPair(a[3])
	}
	p.m.pipes++
	pair := &socketPair{id: p.m.pipes}
	one, two := &socket{pair: pair}, &socket{pair: pair, second: true}
	one.peerCred = p.credentials()
	one.lastPID, two.lastPID = p.pid, p.pid
	two.peerCred = one.peerCred
	one.peer, two.peer = two, one
	const readWrite = 2 // O_RDWR
	first := p.newFD(&fd{kind: socketFD, sock: one, flags: readWrite, refs: 1})
	second := p.newFD(&fd{kind: socketFD, sock: two, flags: readWrite, refs: 1})
	p.write(a[3], le32(uint32(first), uint32(second)))
	return 0
}

// tell notes that something has happened to a socket that a kqueue watching it for what is
// new is told of, to read or to write. As measured of a pair of the local domain: to read,
// what the other sent arriving and the other sending no more or closing, and not a read or a
// write of its own; to write, the other reading what it sent or closing, and not a write of
// its own. From the source, not measured: to write, its own saying it sends no more, and its
// being connected.
func (s *socket) tell(read, write bool) {
	s.told[0] += uint64(truth(read))
	s.told[1] += uint64(truth(write))
}

func (p *Process) socketChanged(s *socket) {
	s.pair.changes++
	p.m.streamChanged(s.pair.id)
	if s.tcp != nil && s.tcp.host != nil { // what has become due for the host's socket (see outbound.go)
		s.tcp.host.settle()
	}
	if s.peer != nil && s.peer.dns != nil {
		p.dnsFeed(s.peer)
	}
}

// socketClosed is the last descriptor of a socket closing: what waited in it to be received is
// gone, and the other can neither send nor receive more than it has.
func (p *Process) socketClosed(f *fd) {
	if f.refs--; f.refs > 0 {
		return // a duplicate is still open, or another process's
	}
	s := f.sock
	if s.control != nil { // nothing is left of it
		if s.control.part == agentsID {
			p.agentsClosed(s.control)
		}
		return
	}
	if s.udp != nil {
		p.udpClosed(s)
		return
	}
	if s.icmp != nil {
		p.icmpClosed(s)
		return
	}
	if s.tcp != nil {
		p.tcpClosed(s, f.flags&flagNonblock == 0)
		return
	}
	if s.datagram != nil {
		p.datagramClosed(s)
	}
	s.gone = true
	s.data = nil
	for _, r := range s.rights { // what was sent to it and never received is nobody's now
		for _, file := range r.files {
			p.dropFD(file)
		}
	}
	s.rights = nil
	s.cantSend, s.cantReceive = true, true
	s.peer.cantSend, s.peer.cantReceive = true, true
	s.peer.tell(true, true)
	// Those who connected to one that listened and were never accepted have nobody now.
	for _, end := range s.pending {
		end.cantSend, end.cantReceive = true, true
		end.peer.cantSend, end.peer.cantReceive = true, true
		end.peer.tell(true, true)
		p.socketChanged(end)
	}
	s.pending, s.listening = nil, false
	p.socketChanged(s)
}

// socketReceive reads from a socket: what is there, up to what was asked for. With nothing there it is
// the end if no more can come, and otherwise a wait, or for one that does not wait an error.
func (p *Process) socketReceive(f *fd, into []stretch, flags uint64) int64 {
	return p.socketReceiveInto(f, &pipeOp{f: f, into: into, flags: flags})
}

// socketReceiveInto is socketReceive for an operation made already, which a recvmsg's is.
func (p *Process) socketReceiveInto(f *fd, op *pipeOp) int64 {
	if f.sock.control != nil {
		return p.controlReceive(f, op)
	}
	if f.sock.udp != nil {
		return p.udpReceive(f, op)
	}
	if f.sock.icmp != nil {
		return p.icmpReceive(f, op)
	}
	if f.sock.tcp != nil {
		return p.tcpReceive(f, op)
	}
	if f.sock.datagram != nil {
		return p.datagramReceive(f, op)
	}
	flags := op.flags
	waits := f.flags&flagNonblock == 0 && flags&messageDontWait == 0
	switch {
	case f.sock.lone: // connected to nobody, as measured
		return -eNOTCONN
	case flags&^(messagePeek|messageWaitAll|messageDontWait) != 0,
		flags&messageWaitAll != 0 && (flags&messagePeek != 0 || !waits): // the second waits, on a Mac, and for how long was not measured
		p.unimplemented("a receive from a socket asked for in a way that was not measured", []uint64{flags})
		return -eNOSYS
	}
	return p.receiveOp(op, waits)
}

// receiveOp is socketReceive for an operation that may also say where what comes beside the
// bytes is wanted (recvmsg).
func (p *Process) receiveOp(op *pipeOp, waits bool) int64 {
	f := op.f
	f.sock.lastPID = p.pid
	for _, s := range op.into {
		op.room += s.size
	}
	if op.room == 0 {
		// Into no room nothing is received, but descriptors at the head of what waits are
		// had all the same, as measured.
		if s := f.sock; len(s.rights) > 0 && s.rights[0].at == 0 {
			with := s.rights[0]
			s.rights = s.rights[1:]
			p.takeRights(op, with)
			p.socketChanged(s)
			return p.received(op)
		}
		return 0
	}
	if r, ok := p.tryReceive(op); ok {
		return r
	}
	if !waits {
		return -eAGAIN
	}
	p.current.pipeOp = op
	p.wait(waitPipe, f.sock.pair.id, time.Time{}, result{})
	return 0
}

func (p *Process) tryReceive(op *pipeOp) (int64, bool) {
	s := op.f.sock
	if s.udp != nil {
		return p.udpTryReceive(op)
	}
	if s.icmp != nil {
		return p.icmpTryReceive(op)
	}
	if p.controlStops(s, "a receive that waited", nil) {
		return -eNOSYS, true
	}
	if s.tcp != nil {
		return p.tcpTryReceive(op)
	}
	if s.datagram != nil {
		return p.tryDatagram(op)
	}
	if s.events != nil || s.route {
		return p.tryKernelMessage(op)
	}
	// What was sent with descriptors beside it starts a message of its own, as measured: a
	// receive takes nothing from before it together with it, and the descriptors come with the
	// first of its bytes. What was sent alone after it is part of it.
	there, with := len(s.data), (*rights)(nil)
	switch {
	case len(s.rights) > 0 && op.flags&messageWaitAll != 0:
		p.unimplemented("a receive that waits for all it asked for (MSG_WAITALL) where descriptors wait with the bytes", nil)
		return -eNOSYS, true
	case len(s.rights) > 0 && s.rights[0].at > 0:
		there = s.rights[0].at
	case len(s.rights) > 0:
		if with = s.rights[0]; len(s.rights) > 1 {
			there = s.rights[1].at
		}
	}
	if n := min(uint64(there), op.room-uint64(op.done)); n > 0 {
		if with != nil && op.flags&messagePeek != 0 {
			p.unimplemented("a look at what a socket has to receive (MSG_PEEK) where descriptors came with it", nil)
			return -eNOSYS, true
		}
		p.put(op, s.data[:n])
		if op.flags&messagePeek != 0 {
			return int64(n), true
		}
		s.data = s.data[n:]
		s.peer.tell(false, true)
		if with != nil {
			s.rights = s.rights[1:]
			p.takeRights(op, with)
		}
		for _, r := range s.rights {
			r.at -= int(n)
		}
		op.done += int64(n)
		p.socketChanged(s)
		if with != nil { // no more is waited for once descriptors have come
			return p.received(op), true
		}
	}
	switch {
	case uint64(op.done) == op.room, op.done > 0 && op.flags&messageWaitAll == 0, s.cantReceive:
		return p.received(op), true
	}
	return 0, false
}

// socketSend writes to a socket: all of it, waiting for room as often as it takes, or for one that
// does not wait as much as there is room for. From one that can send no more it is an error, and
// a signal. Written says that it came by write, which is remembered of the descriptor.
func (p *Process) socketSend(f *fd, data []byte, flags uint64, written bool) int64 {
	switch {
	case f.sock.control != nil:
		return p.controlSend(f, data, flags)
	case f.sock.udp != nil:
		return p.udpSend(f, data, flags, 0, 0, nil)
	case f.sock.icmp != nil:
		return p.icmpSend(f, data, flags, 0, 0, nil)
	case f.sock.tcp != nil:
		return p.tcpSend(f, data, flags, written)
	case f.sock.route:
		return p.routeSend(data)
	case f.sock.events != nil: // the kernel takes nothing on its event socket
		return -eOPNOTSUPP
	case f.sock.lone: // connected to nobody, as measured
		return -eNOTCONN
	case flags&^(messageDontWait|messageNoSignal) != 0:
		p.unimplemented("a send to a socket asked for in a way that was not measured", []uint64{flags})
		return -eNOSYS
	case len(data) == 0:
		p.unimplemented("a send of nothing to a socket", nil)
		return -eNOSYS
	}
	return p.sendOp(&pipeOp{f: f, data: data, sending: true, flags: flags}, written)
}

// sendOp is socketSend for an operation that may have descriptors to go with the bytes (sendmsg).
func (p *Process) sendOp(op *pipeOp, written bool) int64 {
	f, flags := op.f, op.flags
	f.sock.lastPID = p.pid
	if f.sock.datagram != nil {
		if op.files != nil {
			for _, file := range op.files {
				p.dropFD(file)
			}
			p.unimplemented("descriptors sent over a datagram socket", nil)
			return -eNOSYS
		}
		return p.datagramSend(f, op.data, flags, 0, 0)
	}
	fail := func(errno int64) int64 {
		for _, file := range op.files {
			p.dropFD(file)
		}
		op.files = nil
		return errno
	}
	switch {
	case f.sock.route:
		return fail(p.routeSend(op.data))
	case f.sock.events != nil:
		return fail(-eOPNOTSUPP)
	case f.sock.lone:
		return fail(-eNOTCONN)
	case flags&^(messageDontWait|messageNoSignal) != 0:
		p.unimplemented("a send to a socket asked for in a way that was not measured", []uint64{flags})
		return fail(-eNOSYS)
	case len(op.data) == 0:
		p.unimplemented("a send of nothing to a socket", nil)
		return fail(-eNOSYS)
	}
	r, ok := p.trySend(op)
	if written && op.done > 0 {
		f.flags |= flagWritten
	}
	if ok {
		return r
	}
	if f.flags&flagNonblock != 0 || flags&messageDontWait != 0 {
		if op.done > 0 {
			return op.done
		}
		return fail(-eAGAIN)
	}
	p.current.pipeOp = op
	p.wait(waitPipe, f.sock.pair.id, time.Time{}, result{})
	return 0
}

// trySend puts in what there is room for, and says whether that is the end of the send. A
// part of what is sent goes in only where there is room for the least a socket takes.
func (p *Process) trySend(op *pipeOp) (int64, bool) {
	s := op.f.sock
	if p.udpStops(s, "a send that waited", nil) || p.icmpStops(s, "a send that waited", nil) || p.controlStops(s, "a send that waited", nil) {
		return -eNOSYS, true
	}
	if s.tcp != nil {
		return p.tcpTrySend(op)
	}
	if s.cantSend {
		for _, file := range op.files { // they go nowhere
			p.dropFD(file)
		}
		op.files = nil
		return p.brokenPipe(op.f, op.flags&messageNoSignal != 0), true
	}
	if op.files != nil {
		// What has descriptors beside it starts a message, and goes in when there is room for
		// all of it, or for what is beside and for the least a socket takes (the source's
		// sosend), the rest following as bytes alone do.
		space := s.space()
		if space < len(op.data)+op.besideSize && (space < s.sendLeast() || space < op.besideSize) {
			return 0, false
		}
		s.peer.rights = append(s.peer.rights, &rights{at: len(s.peer.data), files: op.files, size: op.besideSize})
		op.files = nil
	}
	for len(op.data) > 0 {
		space := s.space()
		if space < len(op.data) && space < s.sendLeast() {
			return 0, false
		}
		n := min(space, len(op.data))
		if !s.peer.cantReceive {
			s.peer.data = append(s.peer.data, op.data[:n]...)
			s.peer.tell(true, false)
		}
		op.data, op.done = op.data[n:], op.done+int64(n)
		p.socketChanged(s)
		if s.cantSend { // whoever that woke has closed the other
			return p.brokenPipe(op.f, op.flags&messageNoSignal != 0), true
		}
	}
	return op.done, true
}

// ready says whether a socket can be received from, or sent to, without waiting, as select has
// it: also when it never will be again, which a receive or a send says at once.
func (s *socket) ready(sending bool) bool {
	if s.udp != nil { // it can always be sent from, as measured of select, and received from when something waits
		return sending || len(s.udp.waiting) > 0 || s.udp.failed != 0 || s.cantReceive
	}
	if s.icmp != nil {
		return sending || len(s.icmp.waiting) > 0 || s.icmp.failed != 0 || s.cantReceive
	}
	if s.control != nil { // as poll has it
		return sending == (s.control.unit != 0) || !sending && len(s.control.answers) > 0
	}
	if s.tcp != nil {
		return s.tcpReady(sending)
	}
	if d := s.datagram; d != nil {
		// It can always be sent on, as measured, and received from when a message waits, or
		// (from the source) when it has something gone wrong to say.
		return sending || len(d.messages) > 0 || d.reset
	}
	if s.lone {
		// One that listens can be read when someone has connected and waits to be accepted,
		// as measured; one connected to nobody can be neither read nor written, by the
		// kernel's source (soreadable and sowriteable want a connection of a stream socket).
		return !sending && len(s.pending) > 0
	}
	if sending {
		return s.cantSend || s.space() >= s.sendLeast()
	}
	return len(s.data) > 0 || s.cantReceive
}

// polled is what poll answers of a socket for the events it was asked about. A Mac's kernel
// asks a kqueue's two filters, the one for reading first: a filter that says the other end has
// gone makes it a hangup, after which everything asked about reading is answered and nothing
// about writing.
func (s *socket) polled(events uint16) uint16 {
	if s.control != nil {
		return s.controlPolled(events)
	}
	if s.udp != nil { // as measured: that it can be written; and of four bits poll has no name for, that the descriptor is none
		if events&0x1E00 != 0 {
			return pollInvalid
		}
		if s.cantSend { // it hung up, and that is all: as measured
			return pollHangup
		}
		if s.cantReceive {
			return events&(pollIn|pollRdNorm) | pollHangup
		}
		answer := events & pollWriting
		if len(s.udp.waiting) > 0 || s.udp.failed != 0 {
			answer |= events & (pollIn | pollRdNorm)
		}
		return answer
	}
	if s.icmp != nil {
		if events&0x1E00 != 0 {
			return pollInvalid
		}
		if s.cantSend {
			return pollHangup
		}
		if s.cantReceive {
			return events&(pollIn|pollRdNorm) | pollHangup
		}
		answer := events & pollWriting
		if len(s.icmp.waiting) > 0 || s.icmp.failed != 0 {
			answer |= events & (pollIn | pollRdNorm)
		}
		return answer
	}
	if s.tcp != nil {
		return s.tcpPolled(events)
	}
	var answer uint16
	if s.datagram != nil {
		if s.ready(false) {
			answer |= events & (pollIn | pollRdNorm)
		}
		return answer | events&pollWriting
	}
	if events&pollReading != 0 && s.ready(false) {
		if answer |= events & (pollIn | pollRdNorm); s.cantReceive {
			answer |= pollHangup | events&pollReading
		}
	}
	if events&pollWriting != 0 && s.ready(true) {
		if s.cantSend {
			answer |= pollHangup
		}
		if answer&pollHangup == 0 {
			answer |= events & pollWriting
		}
	}
	return answer
}

// socketStat is the struct stat64 of a socket: it can be read while more can come or something
// is there, and written while it can send.
func (p *Process) socketStat(f *fd) []byte {
	s := f.sock
	if s.control != nil {
		return p.controlStat(s.control)
	}
	if s.udp != nil {
		return p.udpStat(s.udp)
	}
	if s.icmp != nil {
		return p.icmpStat(s.icmp)
	}
	if s.tcp != nil {
		return p.tcpStat(f)
	}
	mode := uint16(syscall.S_IFSOCK)
	if !s.cantReceive || len(s.data) > 0 {
		mode |= 0o444
	}
	if !s.cantSend {
		mode |= 0o222
	}
	b := make([]byte, 144)
	le.PutUint32(b, 0xFFFFFFFF) // of no device
	le.PutUint16(b[4:], mode)
	// Its number is one the kernel makes up for each socket.
	le.PutUint64(b[8:], 0x9E3779B97F4A7C15*(2*s.pair.id+uint64(truth(s.second))))
	le.PutUint32(b[16:], p.uid)
	le.PutUint32(b[20:], p.gid)
	le.PutUint64(b[96:], uint64(len(s.data)))
	le.PutUint32(b[112:], uint32(s.size(s.sends))) // as measured: what it sends at once
	return b
}

// socketOf is the socket a descriptor is of, or the error a call for sockets answers of one
// that is none.
func (p *Process) socketOf(n uint64) (*fd, int64) {
	switch f := p.fds[n]; {
	case f == nil:
		return nil, -eBADF
	case f.kind != socketFD:
		return nil, -eNOTSOCK
	default:
		return f, 0
	}
}

// sysSendto is sendto(socket, data, size, how, to whom, the size of that): to the other of the
// pair, as these are connected.
func sysSendto(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	if f.sock.datagram != nil {
		if a[2] > datagramMost { // too long to be sent: what it holds is not read
			return p.datagramSend(f, make([]byte, datagramMost+1), a[3], a[4], a[5])
		}
		return p.datagramSend(f, p.read(a[1], a[2]), a[3], a[4], a[5])
	}
	switch {
	case a[4] != 0 && f.sock.udp != nil:
		return p.udpSend(f, p.read(a[1], a[2]), a[3], a[4], uint64(uint32(a[5])), nil)
	case a[4] != 0 && f.sock.icmp != nil:
		return p.icmpSend(f, p.read(a[1], a[2]), a[3], a[4], uint64(uint32(a[5])), nil)
	case a[4] == 0:
	case f.sock.tcp == nil:
		p.unimplemented("sendto with an address, on a stream socket", a)
		return -eNOSYS
	// Of TCP the address is read and then not looked at, as measured: one of less than two
	// bytes is EINVAL and one of more than 255 ENAMETOOLONG, whatever the socket is.
	case uint32(a[5]) < 2:
		return -eINVAL
	case uint32(a[5]) > mostOfAddress:
		return -eNAMETOOLONG
	case !p.mappedAll(a[4], a[4]+uint64(uint32(a[5]))): // and one that is nowhere EFAULT
		return -eFAULT
	}
	return p.socketSend(f, p.read(a[1], a[2]), a[3], false)
}

// sysRecvfrom is recvfrom(socket, where, room, how, where to say from whom, and how long that is).
func sysRecvfrom(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	if f.sock.datagram != nil {
		return p.socketReceiveInto(f, &pipeOp{f: f, into: []stretch{{a[1], a[2]}}, flags: a[3], address: a[4], length: a[5]})
	}
	if f.sock.tcp != nil || f.sock.udp != nil || f.sock.icmp != nil {
		return p.socketReceiveInto(f, &pipeOp{f: f, into: []stretch{{a[1], a[2]}}, flags: a[3], address: a[4], length: a[5]})
	}
	if a[4] != 0 {
		p.unimplemented("recvfrom asking whom it is from, on a stream socket", a)
		return -eNOSYS
	}
	return p.socketReceive(f, []stretch{{a[1], a[2]}}, a[3])
}

// sysShutdown is shutdown(socket, which way: receiving, sending or both). To send no more is
// what was measured: the other then receives what was sent and the end. A socket that already
// cannot is not connected, to a Mac's kernel.
func sysShutdown(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	s := f.sock
	const sending = 1 // SHUT_WR
	switch {
	case s.udp != nil && s.udp.connected:
		return p.udpShutdown(s, a)
	case s.udp != nil && uint32(a[1]) > 2: // a way there is not: as measured
		return -eINVAL
	case s.udp != nil: // connected to nobody, whichever way: as measured
		return -eNOTCONN
	case s.icmp != nil:
		return p.icmpShutdown(s, a)
	case p.controlStops(s, "shutdown", a):
		return -eNOSYS
	case s.tcp != nil:
		return p.tcpShutdown(s, a)
	case s.route:
		p.unimplemented("shutdown of a routing socket, after which what it answers was not measured", a)
		return -eNOSYS
	case s.events != nil:
		p.unimplemented("shutdown of the kernel's event socket, which was not measured", a)
		return -eNOSYS
	case s.datagram != nil:
		p.unimplemented("shutdown of a datagram socket", a)
		return -eNOSYS
	case s.lone && uint64(int64(int32(a[1]))) <= 2: // connected to nobody: from the source (soshutdown), not measured
		return -eNOTCONN
	case uint64(int64(int32(a[1]))) > 2:
		return -eINVAL
	}
	how := int32(a[1])
	// Match XNU soshutdownlock: SHUT_RD / SHUT_RDWR checks and flushes receive first,
	// then SHUT_WR / SHUT_RDWR checks and shuts down send. If either requested direction
	// was already shut down, return ENOTCONN (after flushing receive in the SHUT_RDWR case
	// where only send was already shut down, as measured on macOS 27.2.1).
	if how != sending {
		if s.cantReceive {
			return -eNOTCONN
		}
		s.data = nil
		for _, r := range s.rights {
			for _, rf := range r.files {
				p.dropFD(rf)
			}
		}
		s.rights = nil
		s.cantReceive = true
		s.tell(true, false)
	}
	if how != 0 {
		if s.cantSend {
			if how == 2 {
				p.socketChanged(s)
			}
			return -eNOTCONN
		}
		s.cantSend, s.peer.cantReceive = true, true
		s.tell(false, true)
		s.peer.tell(true, false)
	}
	p.socketChanged(s)
	return 0
}

// What getsockopt and setsockopt are asked about a socket.
const (
	optionSendSize     = 0x1001 // SO_SNDBUF
	optionReceiveSize  = 0x1002 // SO_RCVBUF
	optionExtensions   = 0x1083 // SO_NP_EXTENSIONS
	optionSendLeast    = 0x1003 // SO_SNDLOWAT
	optionReceiveLeast = 0x1004 // SO_RCVLOWAT
	optionError        = 0x1007 // SO_ERROR
	optionType         = 0x1008 // SO_TYPE
	optionToRead       = 0x1020 // SO_NREAD
	optionNoSignal     = 0x1022 // SO_NOSIGPIPE
	optionDefunct      = 0x1100 // SO_DEFUNCTOK
	optionToSend       = 0x1024 // SO_NWRITE
)

// optionPeerCred is LOCAL_PEERCRED, which a local socket is asked at any level but the socket's
// own: the source looks at the option alone, and levels 0, 6 and 12345 answer alike, as measured.
const optionPeerCred = 1

// optionPeerPID and optionPeerEffectivePID are LOCAL_PEERPID and LOCAL_PEEREPID.
const (
	optionPeerPID          = 2
	optionPeerEffectivePID = 3
	optionPeerToken        = 6 // LOCAL_PEERTOKEN
)

// peerPID is LOCAL_PEERPID of a local socket, and LOCAL_PEEREPID, which is the same where no
// socket acts for another process, as none does here (tests/kernel/sockets/peerpid.c, as
// measured on macOS 27.2.1): the process that last used the socket it is connected to. That is
// who made it; who bound it, told it to listen, connected it, or accepted on it; and who last
// sent on it, received from it or polled it: to ask it its kind does not count. One accepted
// starts with the last user of the one that listened. With no socket connected to, or that
// one closed, it is ENOTCONN; a datagram socket has the one it sends to.
// From the source, not measured: a kqueue's watch of a socket counts as a poll does.
func (s *socket) peerPID() ([]byte, int64) {
	other := s.peer
	if s.datagram != nil {
		other = s.datagram.to
	} else if s.lone {
		other = nil
	}
	if other == nil || other.gone {
		return nil, -eNOTCONN
	}
	return le32(other.lastPID), 0
}

// credentials is the process as a struct xucred says it (cru2x): a version of 0, the user it
// acts as, how many groups it is in and up to 16 of them, the one it acts as first.
func (p *Process) credentials() []byte {
	groups := p.groupList()
	groups = groups[:min(len(groups), 16)]
	b := make([]byte, 76)
	le.PutUint32(b[4:], p.uid)
	le.PutUint16(b[8:], uint16(len(groups)))
	copy(b[12:], le32(groups...))
	return b
}

// peerCredentials is LOCAL_PEERCRED of a local socket (tests/kernel/sockets/peercred.c, as
// measured on macOS 27.2.1 and, as root, in a virtual machine, macOS 27.2): who the other end
// was when the two were connected, which stays so when that end is closed. The end that
// connected has who told the other to listen, as soon as it has connected; the end that was
// accepted has who connected; each of a pair has who made it. A stream socket that is not
// connected is ENOTCONN and a datagram socket EINVAL, one of a pair too.
func (s *socket) peerCredentials() ([]byte, int64) {
	switch {
	case s.datagram != nil:
		return nil, -eINVAL
	case s.peerCred == nil:
		return nil, -eNOTCONN
	}
	return s.peerCred, 0
}

// sysGetsockopt is getsockopt(socket, level, option, where its value goes, how much room there
// is and then how much was used).
func sysGetsockopt(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	a = append([]uint64(nil), a...)
	a[1], a[2] = uint64(int64(int32(a[1]))), uint64(int64(int32(a[2])))
	var value uint32
	if f.sock.udp != nil || f.sock.icmp != nil {
		var (
			said     []byte
			errno    int64
			measured bool
		)
		if f.sock.udp != nil {
			said, errno, measured = p.udpOption(f, a)
			if !measured {
				p.udpStops(f.sock, "getsockopt of an option", a)
				return -eNOSYS
			}
		} else {
			said, errno, measured = p.icmpOption(f, a)
			if !measured {
				p.icmpStops(f.sock, fmt.Sprintf("getsockopt level %d option %#x", a[1], a[2]), a)
				return -eNOSYS
			}
		}
		room := min(int(p.u32(a[4])), len(said)) // how much room there is is read first: EFAULT of nowhere, as measured
		if errno != 0 {
			return errno
		}
		if a[3] == 0 {
			room = 0
		}
		p.write(a[3], said[:room])
		p.write(a[4], le32(uint32(room)))
		return 0
	}
	if f.sock.control != nil && f.sock.control.part == agentsID && a[1] == protocolControl {
		return p.agentsGetOption(f.sock.control, a)
	}
	if f.sock.control != nil {
		said, measured := p.controlOption(f.sock, a)
		if a[1] == levelSocket && a[2] == optionNoSignal {
			said, measured = uint32(truth(f.noSigpipe)), true
		}
		if !measured {
			p.controlStops(f.sock, "getsockopt of an option", a)
			return -eNOSYS
		}
		value = said
		a[1], a[2] = levelSocket, optionType
	}
	if f.sock.tcp != nil {
		if said, more := p.tcpOption(f.sock, a); more {
			room := min(int(p.u32(a[4])), len(said))
			if a[3] == 0 {
				room = 0
			}
			p.write(a[3], said[:room])
			p.write(a[4], le32(uint32(room)))
			return 0
		}
		if a[1] == levelSocket && a[2] == optionNoSignal {
			value = uint32(truth(f.noSigpipe))
		} else if value, errno = p.tcpGetsockopt(f.sock, a); errno != 0 {
			return errno
		}
		a[1], a[2] = levelSocket, optionType // answered: what follows writes it
	}
	if f.sock.control == nil && f.sock.tcp == nil && !f.sock.route && f.sock.events == nil && a[1] == levelSocket && a[2] == optionExtensions {
		// SO_NP_EXTENSIONS of a socket of the local domain: whether it was told that options
		// may be set on it after it was shut down, and that this is all there is to tell it.
		said := le32(uint32(truth(f.sock.optionsWhenShut)), 1)
		room := min(int(p.u32(a[4])), len(said))
		if a[3] == 0 {
			room = 0
		}
		p.write(a[3], said[:room])
		p.write(a[4], le32(uint32(room)))
		return 0
	}
	if local := f.sock.control == nil && f.sock.tcp == nil && !f.sock.route && f.sock.events == nil && a[1] != levelSocket; local && (a[2] == optionPeerCred || a[2] == optionPeerPID || a[2] == optionPeerEffectivePID || a[2] == optionPeerToken) {
		said, errno := f.sock.peerCredentials()
		if a[2] != optionPeerCred {
			said, errno = f.sock.peerPID()
		}
		if a[2] == optionPeerToken && errno == 0 {
			// LOCAL_PEERTOKEN (tests/kernel/sockets/peertoken.c, as measured on macOS 27.2.1):
			// the audit token of that process, and EINVAL once it has ended.
			switch about := p.m.process(le.Uint32(said)); {
			case about != nil:
				said = auditToken(about.uid, about.gid, about.pid, about.version, about.auditSessionOf())
			case le.Uint32(said) == launchdPID:
				said = auditToken(0, 0, launchdPID, launchdLineage.version, auditSession)
			default:
				return -eINVAL
			}
		}
		if errno != 0 {
			return errno
		}
		room := min(int(p.u32(a[4])), len(said))
		if a[3] == 0 {
			room = 0
		}
		p.write(a[3], said[:room])
		p.write(a[4], le32(uint32(room)))
		return 0
	}
	switch {
	case f.sock.control != nil:
	case f.sock.tcp != nil:
	case a[1] != levelSocket:
	case f.sock.route:
		if value, errno = p.routeOption(f.sock, a); errno != 0 {
			return errno
		}
	case a[2] == optionType && f.sock.events != nil:
		value = socketRaw
	case a[2] == optionReceiveSize && f.sock.events != nil:
		value = f.sock.events.room
	case a[2] == optionToRead && f.sock.events != nil: // the first event that waits, as measured of none and of one
		value = f.sock.firstKernelMessage()
	case f.sock.events != nil:
		p.unimplemented("getsockopt of the kernel's event socket other than its type and what it holds", a)
		return -eNOSYS
	case f.sock.datagram != nil && a[2] == optionReuse:
		value = uint32(truth(f.sock.reuse)) * optionReuse
	case a[2] == optionShare:
		value = uint32(truth(f.sock.reusePort)) * optionShare
	case f.sock.datagram != nil && a[2] == optionType:
		value = socketDatagram
	case f.sock.datagram != nil && a[2] == optionSendSize:
		value = datagramMost
	case f.sock.datagram != nil && a[2] == optionReceiveSize:
		if value = datagramRoom; f.sock.takes != 0 {
			value = uint32(f.sock.takes)
		}
	case f.sock.datagram != nil && a[2] == optionNoSignal: // kept and said back, as of a stream socket: as measured
		value = uint32(truth(f.noSigpipe))
	case f.sock.datagram != nil:
		p.unimplemented("getsockopt of a datagram socket other than its kind and its sizes", a)
		return -eNOSYS
	case a[2] == optionReuse:
		value = uint32(truth(f.sock.reuse)) * optionReuse
	case a[2] == optionSendSize:
		value = uint32(f.sock.size(f.sock.sends))
	case a[2] == optionReceiveSize:
		value = uint32(f.sock.size(f.sock.takes))
	case a[2] == optionSendLeast:
		value = uint32(f.sock.sendLeast())
	case a[2] == optionReceiveLeast:
		value = 1
	case a[2] == optionError: // nothing here goes wrong with a pair
	case a[2] == optionType:
		value = socketStream
	case a[2] == optionToRead:
		value = uint32(len(f.sock.data))
	case a[2] == optionToSend: // what was sent waits in the other, not in this one
	case a[2] == optionDefunct && f.sock.datagram == nil && f.sock.events == nil:
		value = uint32(truth(f.sock.defunct))
	case a[2] == optionNoSignal:
		value = uint32(truth(f.noSigpipe))
	default:
		a[1] = 0
	}
	if a[1] != levelSocket {
		p.unimplemented("getsockopt of an option that was not measured", a)
		return -eNOSYS
	}
	// As much of the four bytes an option is as there is room for, and how much that was: all
	// four into more room (perl asks with 256), fewer into less, as measured.
	room := min(p.u32(a[4]), 4)
	if a[3] == 0 { // nowhere to write it: none of it is written, and that is said, as measured
		room = 0
	}
	p.write(a[3], le32(value)[:room])
	p.write(a[4], le32(room))
	return 0
}

// sysSetsockopt is setsockopt(socket, level, option, its value, the size of that). A socket
// that can neither send nor receive takes none.
func sysSetsockopt(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	a = append([]uint64(nil), a...)
	a[1], a[2], a[4] = uint64(int64(int32(a[1]))), uint64(int64(int32(a[2]))), uint64(uint32(a[4]))
	switch {
	case f.sock.control != nil && f.sock.control.unit != 0 && a[1] == levelSocket && a[2] == optionReceiveSize && a[4] == 4 && p.u32(a[3]) >= 300 && p.u32(a[3]) <= 1<<20: // kept as it is given, as measured from 300 to 1 MB
		f.sock.control.holds = p.u32(a[3])
		return 0
	case f.sock.control != nil && a[1] == levelSocket && a[2] == optionNoSignal && a[4] == 4: // as measured
		f.noSigpipe = p.u32(a[3]) != 0
		return 0
	case f.sock.udp != nil:
		return p.udpSetsockopt(f, a)
	case f.sock.icmp != nil:
		return p.icmpSetsockopt(f, a)
	case f.sock.control != nil && f.sock.control.part == agentsID && a[1] == protocolControl:
		return p.agentsSetOption(f.sock.control, a)
	case p.controlStops(f.sock, "setsockopt", a):
		return -eNOSYS
	case f.sock.tcp != nil:
		return p.tcpSetsockopt(f, a)
	case f.sock.route:
		return p.routeSetOption(a)
	case f.sock.cantSend && f.sock.cantReceive && !f.sock.optionsWhenShut:
		return -eINVAL
	case f.sock.events == nil && a[1] == levelSocket && a[2] == optionExtensions:
		// SO_NP_EXTENSIONS (struct so_np_extensions: flags and which of them are meant), as
		// measured on macOS 27.2.1 of stream and datagram sockets of the local domain
		// (tests/kernel/sockets/npx.c): fewer than eight bytes, or a flag meant that is not
		// the one there is, is EINVAL; the one there is (SONPX_SETOPTSHUT) lets options be
		// set after the socket was shut down, which is otherwise EINVAL, this one too.
		if a[4] < 8 || p.u32(a[3]+4)&^1 != 0 {
			return -eINVAL
		}
		if p.u32(a[3]+4)&1 != 0 {
			f.sock.optionsWhenShut = p.u32(a[3])&1 != 0
		}
		return 0
	case f.sock.events != nil:
		// Of the kernel's event socket, how much it holds of what has not been read, which
		// configd sets: at least one byte (EINVAL), as measured. The most a socket may hold is
		// the machine's own (8 MB on the Mac measured, where more is made that): more stops.
		if a[1] != levelSocket || a[2] != optionReceiveSize || a[4] != 4 {
			p.unimplemented("setsockopt of the kernel's event socket other than what it holds", a)
			return -eNOSYS
		}
		switch room := int32(p.u32(a[3])); {
		case room < 1:
			return -eINVAL
		case room > 8<<20:
			p.unimplemented("more room for a socket than was measured to be the most", a)
			return -eNOSYS
		default:
			f.sock.events.room = uint32(room)
		}
		return 0
	case a[1] == levelSocket && a[2] == optionSendLeast:
		// The least room it wants before it is written to, which rsync sets: as measured, no
		// more than a socket holds, and at least one byte (EINVAL, as for a number of another
		// size). A thread that waits to send is looked at again, as it may now have room enough.
		if a[4] != 4 || int32(p.u32(a[3])) < 1 {
			return -eINVAL
		}
		f.sock.least = min(int(p.u32(a[3])), f.sock.size(f.sock.sends))
		p.socketChanged(f.sock)
		return 0
	case a[1] == levelSocket && (a[2] == optionSendSize || a[2] == optionReceiveSize) && f.sock.datagram == nil:
		// How much a stream socket sends before the other receives, and how much it says it
		// takes: at least one byte (EINVAL), and no more than the machine's most, which was
		// 8 MB on the Mac measured, where more is made that: more stops here. What it sends
		// is what it then holds for the other; what it takes changes nothing but what it
		// says, as measured (a pair filled with each set to 4096 and 65536).
		size := int32(p.u32(a[3]))
		switch {
		case a[4] != 4 || size < 1:
			return -eINVAL
		case size > 8<<20:
			p.unimplemented("setsockopt of a size past 8 MB, which is cut to the machine's own most", a)
			return -eNOSYS
		case a[2] == optionSendSize:
			// The least room it wants is no more than it sends, and stays so when the size
			// grows again: as measured.
			if f.sock.sends = int(size); f.sock.sendLeast() > int(size) {
				f.sock.least = int(size)
			}
			p.socketChanged(f.sock) // a thread that waits to send may now have room
		default:
			f.sock.takes = int(size)
		}
		return 0
	case a[1] == levelSocket && a[2] == optionReceiveSize && f.sock.datagram != nil:
		// How much a datagram socket of the local domain holds, as measured on macOS 27.2.1
		// (tests/kernel/sockets/dgbuf.c): of at least four bytes, the first four of which are
		// read, at least 1 (EINVAL), and no more than the machine's most, 8 MB, which more is
		// made. As many messages then fit as that has room for (see datagramSend).
		size := int32(0)
		if a[4] >= 4 {
			size = int32(p.u32(a[3]))
		}
		if size < 1 {
			return -eINVAL
		}
		f.sock.takes = int(min(size, 8<<20))
		return 0
	case a[1] == levelSocket && a[2] == optionReuse:
		// SO_REUSEADDR on AF_UNIX stream/datagram sockets (rpcbind, cupsd): XNU's
		// setsockopt checks NULL optval with nonzero optlen (EFAULT) before
		// sooptcopyin checks optlen < 4 (EINVAL) and reads the first 4 bytes;
		// uipc_bind still returns EADDRINUSE on an existing path. Measured on macOS 27.2.1.
		if a[3] == 0 && a[4] != 0 {
			return -eFAULT
		}
		if a[4] < 4 {
			return -eINVAL
		}
		f.sock.reuse = p.u32(a[3]) != 0
		return 0
	case a[1] == levelSocket && a[2] == optionShare:
		// SO_REUSEPORT of a local socket (libcups sets it on the one it connects to cupsd by):
		// kept and said back as 512, as measured of a stream socket, a datagram socket and one
		// of a pair; what is refused is as of SO_REUSEADDR, the two being one case in the source.
		if a[3] == 0 && a[4] != 0 {
			return -eFAULT
		}
		if a[4] < 4 {
			return -eINVAL
		}
		f.sock.reusePort = p.u32(a[3]) != 0
		return 0
	case a[1] == levelTCP && a[2] == 1 && a[4] == 4:
		// TCP_NODELAY of a local socket, which libcups sets too: EOPNOTSUPP, as measured of all
		// three kinds.
		return -eOPNOTSUPP
	case a[1] == levelSocket && a[2] == optionDefunct && a[4] == 4 && f.sock.datagram == nil && f.sock.events == nil:
		// That the kernel may take the socket from a process it puts to sleep (SO_DEFUNCTOK),
		// which libsystem_dnssd says of its own: kept and said back, as measured; nothing here
		// puts a process to sleep.
		f.sock.defunct = p.u32(a[3]) != 0
		return 0
	case a[1] != levelSocket || a[2] != optionNoSignal || a[4] != 4 && a[4] != 8: // of 8 bytes the first 4 are looked at, as measured (libsystem_dnssd asks so)
		p.unimplemented("setsockopt of an option that was not measured", a)
		return -eNOSYS
	}
	f.noSigpipe = p.u32(a[3]) != 0
	return 0
}

// socketName answers getsockname and getpeername with an address: the one a socket was bound
// to, as it was given and as long as it was said to be (as measured: 106 bytes of a
// sockaddr_un given whole), or for one with no name the 16 bytes that say so. As much of it as
// there is room for is written, and how long the whole of it is, as measured.
func (p *Process) socketName(a []uint64, name []byte) int64 {
	if name == nil {
		name = append([]byte{16, domainLocal}, make([]byte, 14)...)
	}
	n := min(uint64(p.u32(a[2])), uint64(len(name)))
	p.write(a[1], name[:n])
	p.write(a[2], le32(uint32(len(name))))
	return 0
}

func sysGetsockname(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	if f.sock.route { // it has none, as measured
		return -eINVAL
	}
	if f.sock.events != nil {
		p.unimplemented("the name of the kernel's event socket, which was not measured", a)
		return -eNOSYS
	}
	if f.sock.control != nil { // it has none, as measured
		return -eOPNOTSUPP
	}
	if f.sock.udp != nil {
		return p.socketName(a, f.sock.udp.name())
	}
	if f.sock.icmp != nil {
		return p.socketName(a, f.sock.icmp.name())
	}
	if t := f.sock.tcp; t != nil && t.local != nil { // as the host says it, of one that has tried to connect beyond the machine
		return p.socketName(a, t.local)
	}
	if t := f.sock.tcp; t != nil { // one with no name yet is nowhere, as measured
		return p.socketName(a, t.named(t.port, t.any || t.port == 0, p.m.tcpOver(t)))
	}
	return p.socketName(a, f.sock.name)
}

// sysGetpeername is the other's name, which a socket that can neither send nor receive has
// none of.
func sysGetpeername(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	switch {
	case errno != 0:
		return errno
	case f.sock.control != nil:
		return p.controlPeer(f.sock, a)
	case f.sock.udp != nil && f.sock.udp.connected:
		if f.sock.udp.distant != nil {
			return p.socketName(a, f.sock.udp.distant)
		}
		return p.socketName(a, f.sock.udp.address(f.sock.udp.far, false, f.sock.udp.farOlder))
	case f.sock.udp != nil: // as measured
		return -eNOTCONN
	case f.sock.icmp != nil && f.sock.icmp.connected:
		return p.socketName(a, f.sock.icmp.distant)
	case f.sock.icmp != nil:
		return -eNOTCONN
	case f.sock.tcp != nil:
		return p.tcpPeer(f.sock, a)
	case f.sock.route: // two bytes, a length and the routing domain: as measured
		return p.socketName(a, []byte{2, domainRoute})
	case f.sock.events != nil:
		p.unimplemented("the name of what the kernel's event socket is connected to, which was not measured", a)
		return -eNOSYS
	case f.sock.datagram != nil && f.sock.datagram.to == nil:
		return -eNOTCONN
	case f.sock.datagram != nil:
		return p.socketName(a, f.sock.datagram.to.name)
	case f.sock.lone: // connected to nobody, as measured
		return -eNOTCONN
	case f.sock.cantSend && f.sock.cantReceive:
		return -eINVAL
	}
	return p.socketName(a, f.sock.peer.name)
}
