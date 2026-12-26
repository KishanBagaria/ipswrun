package emulator

import (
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
	messageOOB        = 1       // MSG_OOB
	messageEOR        = 8       // MSG_EOR: carried by the last mbuf
	messageSkipFilter = 0x40000 // MSG_SKIPCFIL: kernel sends only
	messagePeek       = 0x2     // MSG_PEEK: what is received stays to be received
	messageWaitAll    = 0x40    // MSG_WAITALL: not less than was asked for, while more can come
	messageDontWait   = 0x80    // MSG_DONTWAIT
	messageNoSignal   = 0x80000 // MSG_NOSIGNAL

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

// sockProto is the protocol-specific behavior behind a socket descriptor.
type sockProto interface {
	changed(p *Process, s *socket)
	peerChanged(p *Process, s *socket)
	close(p *Process, s *socket, waits bool)

	bind(p *Process, s *socket, a []uint64) int64
	listen(p *Process, s *socket, a []uint64) int64
	connect(p *Process, f *socketFD, a []uint64) int64
	accept(p *Process, f *socketFD, a []uint64) int64
	tryAccept(p *Process, op *pipeOp) (int64, bool)

	send(p *Process, f *socketFD, data []byte, flags uint64, written bool) int64
	sendto(p *Process, f *socketFD, a []uint64) int64
	sendmsg(p *Process, f *socketFD, h messageHeader, a []uint64) int64
	trySend(p *Process, op *pipeOp) (int64, bool)

	receive(p *Process, f *socketFD, op *pipeOp) int64
	recvfrom(p *Process, f *socketFD, a []uint64) int64
	tryReceive(p *Process, op *pipeOp) (int64, bool)

	shutdown(p *Process, s *socket, a []uint64) int64
	getsockopt(p *Process, f *socketFD, a []uint64) int64
	setsockopt(p *Process, f *socketFD, a []uint64) int64
	getsockname(p *Process, s *socket, a []uint64) int64
	getpeername(p *Process, s *socket, a []uint64) int64
	ioctl(p *Process, f *socketFD, a []uint64) int64
	stat(p *Process, f *socketFD) []byte

	ready(s *socket, sending bool) bool
	polled(s *socket, events uint16) uint16
	filtered(s *socket, filter int16, least int64) (data int64, ended bool, lowat int64, applies bool)
	told(s *socket, filter int16) uint64
	wrong() uint32
	sockEvents(s *socket) (bits uint32, eof bool, data int64, ok bool)
	acceptsExcept() bool

	preWrite(s *socket) int64
	writeUnreadable(p *Process, f *socketFD, a []uint64) int64
}

type localStreamer interface {
	local() *localStream
}

type kernelMessager interface {
	sockProto
	kernelQ() *kernelQueue
	kernelRoom() int
}

// baseProto provides default implementations shared by socket protocols.
type baseProto struct{}

func (baseProto) changed(*Process, *socket)                      {}
func (baseProto) peerChanged(*Process, *socket)                  {}
func (baseProto) wrong() uint32                                  { return 0 }
func (baseProto) sockEvents(*socket) (uint32, bool, int64, bool) { return 0, false, 0, false }
func (baseProto) acceptsExcept() bool                            { return true }
func (baseProto) preWrite(*socket) int64                         { return 0 }
func (baseProto) writeUnreadable(p *Process, f *socketFD, a []uint64) int64 {
	return p.socketSend(f, nil, 0, true)
}
func (baseProto) told(s *socket, filter int16) uint64        { return s.pair.changes }
func (baseProto) listen(*Process, *socket, []uint64) int64   { return -eOPNOTSUPP }
func (baseProto) accept(*Process, *socketFD, []uint64) int64 { return -eOPNOTSUPP }
func (baseProto) trySend(*Process, *pipeOp) (int64, bool)    { return 0, false }
func (baseProto) tryAccept(*Process, *pipeOp) (int64, bool)  { return 0, false }
func (baseProto) polled(s *socket, events uint16) uint16     { return s.streamPolled(events) }
func (baseProto) stat(p *Process, f *socketFD) []byte        { return f.sock.basicStat(p, socketSize) }

func recvfromWithAddr(p *Process, f *socketFD, a []uint64) int64 {
	return p.socketReceiveInto(f, &pipeOp{f: f, into: []stretch{{a[1], a[2]}}, flags: a[3], address: a[4], length: a[5]})
}

type socket struct {
	proto sockProto
	pair  *socketPair
	peer  *socket
	data  []byte // what was sent to it and waits to be received
	// What it can no longer do: send, since it said so or the other has gone, and receive
	// more than is there already, since the other said so or has gone.
	cantSend, cantReceive bool
	second                bool // of the two, the one made second
	// lastPID is the process that last used it (see peerPID), and gone that it was closed.
	lastPID    uint32
	lastUnique uint64
	lastUUID   [16]byte
	ioOwner    int32 // so_pgid, positive for a process and negative for a group
	async      bool  // SS_ASYNC, shared by duplicate descriptors
	gone       bool
	draining   bool // SS_DRAINING after close of a descriptor with outstanding I/O
	// told is how often something has happened that a kqueue watching for what is new is
	// told of: to read, and to write (see fd.told).
	told [2]uint64
	// socreate records SS_PRIV at creation, before any descriptor transfers.
	privileged bool
	selecting  [2]bool // SB_SEL, retained past a select timeout until sowakeup
	// restrictions are the deny flags SO_RESTRICTIONS has set (see restrict).
	restrictions uint32
}

// XNU so_update_last_owner_locked updates the executable UUID on a
// process change. An exec that keeps both process IDs leaves it alone.
func (s *socket) usedBy(p *Process) {
	if s.lastPID != p.pid || s.lastUnique != p.unique {
		s.lastPID, s.lastUnique, s.lastUUID = p.pid, p.unique, p.uuid
	}
}

func (s *socket) tcpProto() *tcp   { t, _ := s.proto.(*tcp); return t }
func (s *socket) udpProto() *udp   { u, _ := s.proto.(*udp); return u }
func (s *socket) icmpProto() *icmp { ic, _ := s.proto.(*icmp); return ic }
func (s *socket) local() *localStream {
	if l, ok := s.proto.(localStreamer); ok {
		return l.local()
	}
	return nil
}

// socketFD is an open descriptor to any kind of socket.
type socketFD struct {
	refFD
	sock *socket
}

func newSocketFD(s *socket, flags uint32) *socketFD {
	return &socketFD{refFD: refFD{fdBase: fdBase{flags: flags}, refs: 1}, sock: s}
}

func (socketFD) watchable() bool                                { return true }
func (f *socketFD) accessMode() uint64                          { return uint64(f.flags & 3) }
func (socketFD) pread(*Process, uint64, uint64) ([]byte, int64) { return nil, -eSPIPE }
func (socketFD) pwrite(*Process, []uint64) int64                { return -eSPIPE }
func (f *socketFD) selectCheck(writing bool) (bool, bool) {
	ready := f.sock.ready(writing)
	f.sock.selecting[truth(writing)] = !ready
	return true, ready
}
func (f *socketFD) drop(p *Process) { p.socketClosed(f) }
func (f *socketFD) read(p *Process, a []uint64) int64 {
	return p.socketReceive(f, []stretch{{a[1], a[2]}}, 0)
}
func (f *socketFD) readv(p *Process, into []stretch) (int64, bool) {
	return p.socketReceive(f, into, 0), true
}
func (f *socketFD) write(p *Process, a []uint64) int64 {
	if errno := f.sock.proto.preWrite(f.sock); errno != 0 {
		return errno
	}
	if r, checked := streamWriteCheck(p, a, func() int64 { return f.sock.proto.writeUnreadable(p, f, a) }); checked {
		return r
	}
	return p.socketSend(f, p.read(a[1], a[2]), 0, true)
}
func (f *socketFD) writev(p *Process, iovAddr, iovcnt uint64) (int64, bool) {
	return p.socketSend(f, p.readIovecs(iovAddr, iovcnt), 0, true), true
}
func (f *socketFD) fstat(p *Process) ([]byte, int64) { return p.socketStat(f), 0 }

// Protocols with socket-buffer wakeups wired to SIGIO (uipc_socket2.c).
func (s *socket) supportsAsync() bool {
	switch s.proto.(type) {
	case *localStream, *datagrams, *tcp, *udp:
		return true
	}
	return false
}

func (s *socket) externalIO() bool {
	switch proto := s.proto.(type) {
	case *tcp:
		return proto.host != nil
	case *udp:
		return proto.host != nil
	}
	return false
}

func (f *socketFD) setAsync(on bool) {
	f.sock.async = on
	f.flags &^= flagAsync
	if on {
		f.flags |= flagAsync
	}
}

func (f *socketFD) ioctl(p *Process, a []uint64) int64 {
	if f.sock.supportsAsync() {
		cmd := uint32(a[1])
		if p.badAsyncInput(cmd, a[2]) {
			return -eFAULT
		}
		switch cmd {
		case ioctlAsync, ioctlSetOwner, ioctlSetSocketGroup: // FIOASYNC, FIOSETOWN, SIOCSPGRP
			if cmd == ioctlAsync {
				on := p.u32(a[2]) != 0
				if on && f.sock.externalIO() {
					p.unimplemented("FIOASYNC on a host-backed socket", a)
					return -eNOSYS
				}
				f.setAsync(on)
			} else {
				f.sock.ioOwner = int32(p.u32(a[2]))
			}
			return 0
		case ioctlGetSocketGroup: // SIOCGPGRP
			if !p.writes(a[2], le32(uint32(f.sock.ioOwner))) {
				return -eFAULT
			}
			return 0
		case ioctlGetOwner: // FIOGETOWN skips copyout in sys_generic.c
			return 0
		case ioctlGetFront, ioctlSetFront:
			if f.sock.tcpProto() != nil || f.sock.udpProto() != nil {
				return -eNXIO
			}
			return -eOPNOTSUPP
		}
	}
	return f.sock.proto.ioctl(p, f, a)
}
func (f *socketFD) fcntlSpecial(p *Process, cmd, arg uint64) (int64, bool) {
	if f.sock.supportsAsync() {
		switch cmd {
		case 4: // F_SETFL
			if arg&flagAsync != 0 && f.sock.externalIO() {
				p.unimplemented("O_ASYNC on a host-backed socket", nil)
				return -eNOSYS, true
			}
			f.setAsync(arg&flagAsync != 0)
			arg &^= flagAsync
		case 5: // F_GETOWN returns the signed low word without negating it
			return int64(uint32(f.sock.ioOwner)), true
		case 6:
			f.sock.ioOwner = int32(arg)
			return 0, true
		}
	}
	return p.pipeFcntl(&f.fdBase, false, cmd, arg)
}
func (f *socketFD) filtered(filter int16, asked kevent) (int64, bool, int64, bool) {
	least := readLeast(filter, asked)
	return f.sock.proto.filtered(f.sock, filter, least)
}
func (f *socketFD) told(_ *Process, filter int16) uint64 {
	return f.sock.proto.told(f.sock, filter)
}
func (f *socketFD) polled(p *Process, events uint16) (uint16, bool) {
	f.sock.usedBy(p)
	if events&0x1E00 != 0 {
		return pollInvalid, true
	}
	return f.sock.polled(events), true
}

// socketIO covers the blocking calls measured in sockclose.c. A
// lingering close no longer holds the fd, and a host connect waits
// for the host rather than the guest socket buffer.
func (op *pipeOp) socketIO() bool {
	if op == nil || op.closing || op.connecting {
		return false
	}
	if f, ok := op.f.(*socketFD); ok {
		switch f.sock.proto.(type) {
		case *datagrams, *udp, *localStream, *tcp, *icmp:
			return true
		}
	}
	return false
}

// fp_drain calls soo_drain only if this fileproc is in use. The
// resulting socket state and wakeups apply to every descriptor and
// process sharing the socket. Closing an idle duplicate has no effect.
func (p *Process) drainSocket(f *socketFD, number uint64, selected bool) {
	if !selected && !slices.ContainsFunc(p.threads, func(t *thread) bool {
		op := t.pipeOp
		return t.state == waiting && t.kind == waitPipe && op.socketIO() && op.f == f && op.number == number
	}) {
		return
	}
	s := f.sock
	s.draining = true
	s.wakeIO(p, true, true)
	p.socketChanged(s)
}

// sbwait returns EBADF before and after sleeping on a draining
// socket. A stream receive interrupted in its second wait returns
// the bytes already taken. accept sleeps on so_timeo instead.
func (p *Process) drainedSocketResult(op *pipeOp) int64 {
	if op.accepting {
		return -eCONNABORTED
	}
	if !op.sending && (op.done != 0 || len(op.beside) != 0) {
		return p.received(op)
	}
	files := op.files
	op.files = nil
	for _, file := range files {
		p.dropFD(file)
	}
	return -eBADF
}

func (f *socketFD) tryOp(p *Process, op *pipeOp) (int64, bool) {
	switch {
	case f.sock.draining && op.socketIO():
		return p.drainedSocketResult(op), true
	case op.closing:
		return 0, len(f.sock.tcpProto().out) == 0
	case op.accepting:
		return p.tryAccept(op)
	case op.connecting:
		return p.tryConnect(op)
	case op.sending:
		return p.trySend(op)
	default:
		return p.tryReceive(op)
	}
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
	case (domain == domainInternet || domain == domainSix) && kind == socketRaw: // root's (see rawip.go)
		return p.rawSocket(domain == domainSix, protocol)
	case (domain == domainInternet || domain == domainSix) && protocol == 0: // a kind of socket there is not (measured: 0, 4 to 10, 77, 258, 65538)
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
			if domain == domainNDRV && kind == socketRaw { // any protocol, as measured of 0 and 77 (see ndrv.go)
				return p.ndrvSocket()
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
	one := &socket{
		proto:   &eventSock{eventFilter: eventFilter{vendor: ^uint32(0), room: 32768}},
		pair:    pair,
		lastPID: p.pid,
	}
	never := &socket{pair: pair, second: true}
	one.peer, never.peer = never, one
	const readWrite = 2 // O_RDWR
	return int64(p.newFD(newSocketFD(one, readWrite)))
}

// sysSocketpair is socketpair(domain, type, protocol, where the two descriptors go).
func sysSocketpair(p *Process, a []uint64) int64 {
	domain, kind, protocol := int32(a[0]), int32(a[1]), int32(a[2])
	// socreate uses pffindtype for protocol zero. Otherwise even a protocol
	// registered for a different type matters (EPROTOTYPE). Raw wildcards
	// don't make every protocol known to other types. See pairtypes.c.
	var matched, known, privileged bool
	register := func(t int32, protocols ...int32) {
		if protocol == 0 && t != 0 || protocol != 0 && slices.Contains(protocols, protocol) {
			matched = matched || kind == t
			known = protocol != 0
		}
	}
	switch domain {
	case domainLocal:
		register(socketStream)
		register(socketDatagram)
	case domainInternet:
		register(socketStream, levelTCP)
		register(socketDatagram, 1, 17)
		register(socketRaw, 2, 4, 41, 47, 50, 51, 255)
		matched = matched || kind == socketRaw
		privileged = protocol != 50 && protocol != 51
	case domainSix:
		register(socketStream, levelTCP)
		register(socketDatagram, 17, 58)
		register(0, 41)
		register(socketRaw, 4, 43, 44, 50, 51, 60, 255)
		matched = matched || kind == socketRaw
		privileged = !slices.Contains([]int32{43, 44, 50, 51, 60}, protocol)
	case 17, 27: // PF_ROUTE, PF_NDRV
		matched = kind == socketRaw
		privileged = domain == 27
	case 29: // PF_KEY
		register(socketRaw, 2)
		privileged = true
	case domainSystem:
		register(socketStream, protocolControl)
		register(socketDatagram, protocolControl)
		register(socketRaw, protocolEvent)
	case 34: // PF_PPP
		register(socketDatagram, 18)
		register(socketRaw, 1)
	case 39: // PF_MULTIPATH
		register(socketStream, levelTCP)
	case 40: // PF_VSOCK
		register(socketStream, 1)
		if matched {
			if protocol == 0 {
				return -eNODEV
			}
			if !p.hasBoolEntitlement("com.apple.private.vsock") {
				return -ePERM
			}
			p.unimplemented("private VSOCK socketpair with entitlement", a)
			return -eNOSYS
		}
	default:
		return -eAFNOSUPPORT
	}
	if !matched {
		if known {
			return -ePROTOTYPE
		}
		return -ePROTONOSUPPORT
	}
	if kind == socketRaw && privileged {
		if p.uid != 0 {
			return -ePERM
		}
		p.unimplemented("privileged raw socketpair", a)
		return -eNOSYS
	}
	// XNU reserves both descriptors before calling soconnect2. Only the
	// local domain implements it. Check copyout before publishing either FD.
	if p.allocFD(p.allocFD(0)+1) >= p.fdLimit() {
		return -eMFILE
	}
	if domain != domainLocal {
		return -eOPNOTSUPP
	}
	if a[3]&tbiMask > vaLimit-8 {
		return -eFAULT
	}
	p.ensureProt(a[3]&tbiMask, 8, true)
	if kind == socketDatagram {
		return p.datagramPair(a[3])
	}
	p.m.pipes++
	pair := &socketPair{id: p.m.pipes}
	one, two := newLocalStreamSocket(pair, false, false), newLocalStreamSocket(pair, true, false)
	cred := p.credentials()
	one.local().peerCred, two.local().peerCred = cred, cred
	one.privileged, two.privileged = p.uid == 0, p.uid == 0
	one.lastPID, two.lastPID = p.pid, p.pid
	one.peer, two.peer = two, one
	const readWrite = 2 // O_RDWR
	first := p.newFD(newSocketFD(one, readWrite))
	second := p.newFD(newSocketFD(two, readWrite))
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
	if read {
		s.selecting[0] = false
	}
	if write {
		s.selecting[1] = false
	}
	s.told[0] += uint64(truth(read))
	s.told[1] += uint64(truth(write))
}

func (s *socket) notifyIO(p *Process) {
	if s.async && !s.gone {
		p.signalIO(s.ioOwner)
	}
}

func (s *socket) wakeIO(p *Process, read, write bool) {
	s.tell(read, write)
	s.notifyIO(p)
}

func (s *socket) networkIO(m *Machine) {
	if s.async && !s.gone {
		m.signalIO(s.ioOwner, 0, 0)
	}
}

func (s *socket) networkWake(m *Machine, read, write bool) {
	s.tell(read, write)
	s.networkIO(m)
}

func (p *Process) socketChanged(s *socket) {
	s.pair.changes++
	p.m.streamChanged(s.pair.id)
	if s.proto != nil {
		s.proto.changed(p, s)
	}
	if s.peer != nil && s.peer.proto != nil {
		s.peer.proto.peerChanged(p, s.peer)
	}
}

func (s *socket) closePair(p *Process) {
	s.gone = true
	s.data = nil
	s.cantSend, s.cantReceive = true, true
	if s.peer != nil {
		s.peer.cantSend, s.peer.cantReceive = true, true
		s.peer.wakeIO(p, true, true)
	}
	p.socketChanged(s)
}

// socketClosed is the last descriptor of a socket closing: what waited in it to be received is
// gone, and the other can neither send nor receive more than it has.
func (p *Process) socketClosed(f *socketFD) {
	if f.refs--; f.refs > 0 {
		return // a duplicate is still open, or another process's
	}
	f.sock.notifyIO(p)
	f.sock.proto.close(p, f.sock, f.flags&flagNonblock == 0)
}

// socketReceive reads from a socket: what is there, up to what was asked for. With nothing there it is
// the end if no more can come, and otherwise a wait, or for one that does not wait an error.
func (p *Process) socketReceive(f *socketFD, into []stretch, flags uint64) int64 {
	return p.socketReceiveInto(f, &pipeOp{f: f, into: into, flags: flags})
}

// socketReceiveInto is socketReceive for an operation made already, which a recvmsg's is.
func (p *Process) socketReceiveInto(f *socketFD, op *pipeOp) int64 {
	return f.sock.proto.receive(p, f, op)
}

// receiveOp is socketReceive for an operation that may also say where what comes beside the
// bytes is wanted (recvmsg).
func (p *Process) receiveOp(op *pipeOp, waits bool) int64 {
	f := op.f.(*socketFD)
	f.sock.usedBy(p)
	for _, s := range op.into {
		op.room += s.size
	}
	if op.room == 0 && f.sock.local() == nil {
		return 0
	}
	if r, ok := p.tryReceive(op); ok {
		return r
	}
	// A local stream checks nonblocking mode only before copying
	// anything. Once data or control has been taken, soreceive waits
	// for the rest of MSG_WAITALL or MSG_WAITSTREAM (localwait.c).
	if !waits && (f.sock.local() == nil || op.done == 0 && len(op.beside) == 0) {
		return -eAGAIN
	}
	return p.waitSocketBuffer(op)
}

func (p *Process) tryReceive(op *pipeOp) (int64, bool) {
	return op.f.(*socketFD).sock.proto.tryReceive(p, op)
}

// Only a call that actually needs to wait sees SS_DRAINING. A
// duplicate can still take queued data, write when there is room,
// and get EAGAIN for an empty nonblocking receive.
func (p *Process) waitSocketBuffer(op *pipeOp) int64 {
	s := op.f.(*socketFD).sock
	if s.draining {
		return p.drainedSocketResult(op)
	}
	waiter := p.current
	var deadline time.Time
	switch proto := s.proto.(type) {
	case *tcp:
		if gives := proto.gives[truth(!op.sending)]; gives != 0 {
			deadline = p.m.clock.now().Add(gives)
		}
	case *icmp:
		if gives := proto.gives[1]; gives != 0 {
			deadline = p.m.clock.now().Add(gives)
		}
	case *udp, *datagrams:
		if op.sending {
			deadline = p.datagramSendDeadline(s)
			op.timed = waiter // a retry may acquire a timeout
		} else if u := s.udpProto(); u != nil && u.gives[1] != 0 {
			deadline = p.m.clock.now().Add(u.gives[1])
		}
	}
	waiter.pipeOp = op
	p.wait(waitPipe, s.pair.id, deadline, result{})
	if !deadline.IsZero() || op.timed != nil {
		op.timed = waiter
		p.armSocketExpiry(waiter)
	}
	return 0
}

// A timed stream operation returns any progress made before the
// timeout. For a datagram the entire operation is still pending.
func (p *Process) armSocketExpiry(waiter *thread) {
	op := waiter.pipeOp
	waiter.expired = func() result {
		waiter.pipeOp = nil
		switch {
		case op.closing:
			return result{}
		case op.sendfileLen != 0:
			p.finishSendfile(op, -eAGAIN)
			return result{x0: eAGAIN, carry: true}
		case op.sending && op.done > 0:
			return result{x0: uint64(op.done)}
		case !op.sending && op.done > 0:
			return p.tcpReceiveResult(op)
		}
		return result{x0: eAGAIN, carry: true}
	}
}

// socketSend writes to a socket: all of it, waiting for room as often as it takes, or for one that
// does not wait as much as there is room for. From one that can send no more it is an error, and
// a signal. Written says that it came by write, which is remembered of the descriptor.
func (p *Process) socketSend(f *socketFD, data []byte, flags uint64, written bool) int64 {
	return f.sock.proto.send(p, f, data, flags, written)
}

// sendOp is socketSend for an operation that may have descriptors to go with the bytes (sendmsg).
func (p *Process) sendOp(op *pipeOp, written bool) int64 {
	f, flags := op.f.(*socketFD), op.flags
	f.sock.usedBy(p)
	r, ok := p.trySend(op)
	if written && op.done > 0 {
		f.flags |= flagWritten
	}
	if ok {
		return r
	}
	if f.flags&flagNonblock != 0 || flags&(messageDontWait|messageNBIO) != 0 {
		if op.done > 0 {
			return op.done
		}
		for _, file := range op.files {
			p.dropFD(file)
		}
		op.files = nil
		return -eAGAIN
	}
	return p.waitSocketBuffer(op)
}

// trySend puts in what there is room for, and says whether that is the end of the send. A
// part of what is sent goes in only where there is room for the least a socket takes.
func (p *Process) trySend(op *pipeOp) (int64, bool) {
	return op.f.(*socketFD).sock.proto.trySend(p, op)
}

// ready says whether a socket can be received from, or sent to, without waiting, as select has
// it: also when it never will be again, which a receive or a send says at once.
func (s *socket) ready(sending bool) bool {
	return s.proto.ready(s, sending)
}

// polled is what poll answers of a socket for the events it was asked about. A Mac's kernel
// asks a kqueue's two filters, the one for reading first: a filter that says the other end has
// gone makes it a hangup, after which everything asked about reading is answered and nothing
// about writing.
func (s *socket) polled(events uint16) uint16 {
	return s.proto.polled(s, events)
}

func (s *socket) streamPolled(events uint16) uint16 {
	var answer uint16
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

func dgramSocketPolled(s *socket, events uint16, readyRead bool) uint16 {
	if s.cantSend {
		return pollHangup
	}
	if s.cantReceive {
		return events&(pollIn|pollRdNorm) | pollHangup
	}
	answer := events & pollWriting
	if readyRead {
		answer |= events & (pollIn | pollRdNorm)
	}
	return answer
}

// socketStat is the struct stat64 of a socket: it can be read while more can come or something
// is there, and written while it can send.
func (p *Process) socketStat(f *socketFD) []byte {
	return f.sock.proto.stat(p, f)
}

func (s *socket) basicStat(p *Process, sendSize uint32) []byte {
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
	le.PutUint32(b[112:], sendSize) // as measured: what it sends at once
	return b
}

// socketOf is the socket a descriptor is of, or the error a call for sockets answers of one
// that is none.
func (p *Process) socketOf(n uint64) (*socketFD, int64) {
	raw := p.fds[n]
	if raw == nil {
		return nil, -eBADF
	}
	f, ok := raw.(*socketFD)
	if !ok {
		return nil, -eNOTSOCK
	}
	return f, 0
}

// sysSendto is sendto(socket, data, size, how, to whom, the size of that): to the other of the
// pair, as these are connected.
func sysSendto(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	return f.sock.proto.sendto(p, f, a)
}

// sysRecvfrom is recvfrom(socket, where, room, how, where to say from whom, and how long that is).
func sysRecvfrom(p *Process, a []uint64) int64 {
	// recvfrom copies in fromlenaddr before recvit looks up the file,
	// even when no address was requested (uipc_syscalls.c).
	if a[5] != 0 && !p.readableAll(a[5], 4) {
		return -eFAULT
	}
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	return f.sock.proto.recvfrom(p, f, a)
}

// sysShutdown is shutdown(socket, which way: receiving, sending or both). To send no more is
// what was measured: the other then receives what was sent and the end. A socket that already
// cannot is not connected, to a Mac's kernel.
func sysShutdown(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	return f.sock.proto.shutdown(p, f.sock, a)
}

// What getsockopt and setsockopt are asked about a socket.
const (
	optionSendSize       = 0x1001 // SO_SNDBUF
	optionReceiveSize    = 0x1002 // SO_RCVBUF
	optionExtensions     = 0x1083 // SO_NP_EXTENSIONS
	optionSendLeast      = 0x1003 // SO_SNDLOWAT
	optionReceiveLeast   = 0x1004 // SO_RCVLOWAT
	optionError          = 0x1007 // SO_ERROR
	optionType           = 0x1008 // SO_TYPE
	optionToRead         = 0x1020 // SO_NREAD
	optionNoSignal       = 0x1022 // SO_NOSIGPIPE
	optionNoAddressError = 0x1023 // SO_NOADDRERR
	optionDefunct        = 0x1100 // SO_DEFUNCTOK
	optionToSend         = 0x1024 // SO_NWRITE
)

// optionRestrictions is SO_RESTRICTIONS, by which Network.framework denies a socket it makes
// ways it is not to be used. restrictIn (SO_RESTRICT_DENY_IN) has listen refused, and
// restrictOut (SO_RESTRICT_DENY_OUT) connect, each EPERM.
const (
	optionRestrictions = 0x1081
	restrictIn         = 0x1
	restrictOut        = 0x2
)

// restrict is setsockopt SO_RESTRICTIONS, as measured on macOS 27.2 of TCP and UDP sockets of
// both domains and of a local stream socket (tests/kernel/sockets/restrictions.c), as XNU's
// so_set_restrictions has it: of fewer than four bytes EINVAL, of more the first four; the
// five deny flags there are (in, out, cellular, expensive and constrained) are added to those the
// socket has, any other bit is let go, and none ever comes off. getsockopt says all but
// constrained (restrictionsSaid). Cellular, expensive and constrained interfaces there are none
// of here, so those three change nothing.
//
// limit(diverge): the host's sockets beyond the machine (--network) are not given SO_RESTRICTIONS, so a connection or datagram denied cellular, expensive or constrained interfaces goes out over one of the host's all the same.
func (p *Process) restrict(s *socket, a []uint64) int64 {
	if a[4] < 4 {
		return -eINVAL
	}
	s.restrictions |= p.u32(a[3]) & 0x1f
	return 0
}

// restrictionsSaid is SO_RESTRICTIONS as getsockopt says it: without constrained (0x10), which
// so_get_restrictions leaves out, as measured.
func (s *socket) restrictionsSaid() uint32 { return s.restrictions & 0xf }

// optionPeerCred is LOCAL_PEERCRED, which a local socket is asked at any level but the socket's
// own: the source looks at the option alone, and levels 0, 6 and 12345 answer alike, as measured.
const optionPeerCred = 1

// optionPeerPID and optionPeerEffectivePID are LOCAL_PEERPID and LOCAL_PEEREPID.
const (
	optionPeerPID          = 2
	optionPeerEffectivePID = 3
	optionPeerToken        = 6 // LOCAL_PEERTOKEN
)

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

func (p *Process) writeSockOptBytes(a []uint64, said []byte) {
	room := min(int(p.u32(a[4])), len(said))
	if a[3] == 0 {
		room = 0
	}
	p.write(a[3], said[:room])
	p.write(a[4], le32(uint32(room)))
}

// writeSockOptU32 writes as much of a four-byte option value as fits in optlen.
func (p *Process) writeSockOptU32(a []uint64, value uint32) int64 {
	// As much of the four bytes an option is as there is room for, and how much that was: all
	// four into more room (perl asks with 256), fewer into less, as measured.
	p.writeSockOptBytes(a, le32(value))
	return 0
}

func (p *Process) writeDgramOpt(a []uint64, said []byte, errno int64) int64 {
	_ = p.u32(a[4]) // how much room there is is read first: EFAULT of nowhere, as measured
	if errno != 0 {
		return errno
	}
	p.writeSockOptBytes(a, said)
	return 0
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
	return f.sock.proto.getsockopt(p, f, a)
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
	return f.sock.proto.setsockopt(p, f, a)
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
	return f.sock.proto.getsockname(p, f.sock, a)
}

// sysGetpeername is the other's name, which a socket that can neither send nor receive has
// none of.
func sysGetpeername(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	return f.sock.proto.getpeername(p, f.sock, a)
}

// sysSendfile is sendfile(fd, s, offset, *len, hdtr, flags) (syscall 337), as measured on
// macOS 27.2.1: sends optional hdtr headers, regular-file bytes from offset (without advancing
// fd's seek position), and optional hdtr trailers to a connected stream socket (AF_UNIX
// SOCK_STREAM or TCP), writing the total byte count sent into *len. Headers count toward a
// positive *len; trailers are always sent in full; *len == 0 sends through EOF.
func sysSendfile(p *Process, a []uint64) int64 {
	// Validation order matches XNU bsd/kern/uipc_syscalls.c and macOS 27.2.1 measurements:
	// fd -> regular file -> socket -> stream socket -> offset -> len ptr -> flags -> read *len.
	src := p.fds[a[0]]
	if src == nil || src.accessMode() == 1 { // O_WRONLY
		return -eBADF
	}
	if _, custom := src.(customStatter); custom {
		return -eNOTSUP
	}
	info, errno := p.describeFD(src)
	if errno != 0 {
		return errno
	}
	if info.mode&syscall.S_IFMT != syscall.S_IFREG {
		return -eNOTSUP
	}
	sf, errno := p.socketOf(a[1])
	if errno != 0 {
		return errno
	}
	if sf.sock.local() == nil && sf.sock.tcpProto() == nil {
		return -eINVAL
	}
	offset := int64(a[2])
	if offset < 0 {
		return -eINVAL
	}
	lenAddr := a[3]
	if lenAddr == 0 {
		return -eINVAL
	}
	if int32(a[5]) != 0 {
		return -eINVAL
	}
	want := int64(p.u64(lenAddr))
	readIOVs := func(iovAddr uint64, cnt int32) ([]byte, int64) {
		if cnt < 0 {
			return nil, -eINVAL
		}
		if cnt == 0 {
			return nil, 0
		}
		var out []byte
		for i := int32(0); i < cnt; i++ {
			base := p.u64(iovAddr + 16*uint64(i))
			size := p.u64(iovAddr + 16*uint64(i) + 8)
			if size > 0 {
				out = append(out, p.read(base, size)...)
			}
		}
		return out, 0
	}
	var payload []byte
	var hdrLen, trailerAt int64
	var trlAddr uint64
	var trlCnt int32
	if hdtr := a[4]; hdtr != 0 {
		hdrAddr := p.u64(hdtr)
		hdrCnt := int32(p.u32(hdtr + 8))
		trlAddr = p.u64(hdtr + 16)
		trlCnt = int32(p.u32(hdtr + 24))
		hdrs, err := readIOVs(hdrAddr, hdrCnt)
		if err != 0 {
			return err
		}
		if hdrAddr != 0 && sf.sock.tcpProto() != nil {
			// XNU uses writev even for a zero-byte header.
			sf.sock.usedBy(p)
		}
		payload = append(payload, hdrs...)
		hdrLen = int64(len(hdrs))
	}
	var fileWant int64
	if remain := info.size - offset; remain > 0 {
		switch {
		case want == 0:
			fileWant = remain
		case want > hdrLen:
			fileWant = min(remain, want-hdrLen)
		}
	}
	for pos, left := uint64(offset), uint64(fileWant); left > 0; {
		chunk := min(left, 1<<20)
		data, err := src.pread(p, pos, chunk)
		if err != 0 {
			return err
		}
		if len(data) == 0 {
			break
		}
		payload = append(payload, data...)
		pos += uint64(len(data))
		left -= uint64(len(data))
	}
	if trlCnt != 0 || a[4] != 0 {
		trls, err := readIOVs(trlAddr, trlCnt)
		if err != 0 {
			return err
		}
		if trlAddr != 0 && sf.sock.tcpProto() != nil {
			trailerAt = int64(len(payload))
			if trailerAt == 0 {
				sf.sock.usedBy(p)
			}
		}
		payload = append(payload, trls...)
	}
	if len(payload) == 0 {
		if t := sf.sock.tcpProto(); t != nil {
			if t.state != tcpConnected {
				return -eNOTCONN
			}
		} else if sf.sock.peer == nil {
			return -eNOTCONN
		}
		p.writes(lenAddr, le64(0))
		return 0
	}
	op := &pipeOp{f: sf, data: payload, sending: true, sendfileLen: lenAddr, trailerAt: trailerAt}
	var r int64
	if sf.sock.tcpProto() != nil {
		r = p.tcpSendPayload(op, false)
	} else if r = sf.sock.local().sendCheck(p, sf, 0); r == 0 {
		r = p.sendOp(op, false)
	}
	if p.current.pipeOp == op {
		return 0
	}
	if r >= 0 && r < int64(len(payload)) && sf.flags&flagNonblock != 0 {
		r = -eAGAIN
	}
	return p.finishSendfile(op, r)
}

// sendfile copies out sbytes even on a failed sbwait. A fault on
// this final copyout does not replace the result (uipc_syscalls.c,
// sockclose.c). The wait may end outside the original syscall.
func (p *Process) finishSendfile(op *pipeOp, r int64) int64 {
	sent := op.done
	if r >= 0 {
		sent, r = r, 0
	}
	prev := p.checkProt
	p.checkProt = true
	defer func() { p.checkProt = prev }()
	p.writes(op.sendfileLen, le64(uint64(max(sent, 0))))
	return r
}
