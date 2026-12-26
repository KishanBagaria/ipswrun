package emulator

import (
	"bytes"
	"syscall"
	"time"
)

// Sockets of the local domain with a name in the file system: one is bound to a path and
// listens, others connect to the path and are accepted, and each accepted end and the one that
// connected are then as the two of a pair (see sockets.go). They are as the kernel's source has
// them (unp_bind, unp_connect and unp_listen in bsd/kern/uipc_usrreq.c; solisten and sonewconn
// in uipc_socket.c and uipc_socket2.c) and as measured on macOS 27.2.1 (tests/kernel/sockets/localsock.c).
// Stream sockets only: a datagram socket, and a socket of any other domain but the system's
// one for events, is not of this file. The name is a file of the
// host's under the home or a mount that the machine knows to be a socket, as a named pipe's
// is (see sysMkfifo).

const (
	eDESTADDRREQ  = 39
	eAFNOSUPPORT  = 47
	eADDRINUSE    = 48
	eISCONN       = 56
	eCONNABORTED  = 53
	eCONNREFUSED  = 61
	mostWaiting   = 128 // kern.ipc.somaxconn: what a backlog is at most, and when none is given
	localAddress  = 106 // a sockaddr_un: its length, the family, and 104 bytes of path
	mostOfAddress = 255 // SOCK_MAXADDRLEN
)

// localBase holds state common to AF_UNIX stream and datagram sockets.
// sorflush clears both water marks but preserves SB_USRSIZE. A later
// SO_RCVBUF restores only the high water mark and leaves SB_DROP set.
type localBase struct {
	flushed, wasResized     bool
	name                    []byte
	takes                   int
	least                   int
	bound, reuse, reusePort bool
	optionsWhenShut         bool
}

func (b *localBase) flushReceive() {
	b.flushed, b.wasResized, b.takes = true, b.takes != 0, 0
}

func (b *localBase) getsockname(p *Process, _ *socket, a []uint64) int64 {
	return p.socketName(a, b.name)
}

func (b *localBase) peerTokenOption(p *Process, a []uint64, peerCred, peerPID func() ([]byte, int64)) int64 {
	said, errno := peerCred()
	if a[2] != optionPeerCred {
		said, errno = peerPID()
	}
	if a[2] == optionPeerToken && errno == 0 {
		// LOCAL_PEERTOKEN (tests/kernel/sockets/peertoken.c, as measured on macOS 27.2.1):
		// the audit token of that process, and EINVAL once it has ended.
		switch about := p.m.process(le.Uint32(said)); {
		case about != nil:
			said = p.tokenOf(about)
		case le.Uint32(said) == launchdPID:
			said = p.auditToken(0, 0, launchdPID, launchdLineage.version, auditSession)
		default:
			return -eINVAL
		}
	}
	if errno != 0 {
		return errno
	}
	p.writeSockOptBytes(a, said)
	return 0
}

func (b *localBase) getsockoptCommon(p *Process, f *socketFD, a []uint64, peerCred, peerPID func() ([]byte, int64)) (int64, bool) {
	if a[1] == levelSocket && a[2] == optionExtensions {
		// SO_NP_EXTENSIONS of a socket of the local domain: whether it was told that options
		// may be set on it after it was shut down, and that this is all there is to tell it.
		p.writeSockOptBytes(a, le32(uint32(truth(b.optionsWhenShut)), 1))
		return 0, true
	}
	if a[1] != levelSocket {
		if a[2] == optionPeerCred || a[2] == optionPeerPID || a[2] == optionPeerEffectivePID || a[2] == optionPeerToken {
			return b.peerTokenOption(p, a, peerCred, peerPID), true
		}
		p.unimplemented("getsockopt of an option that was not measured", a)
		return -eNOSYS, true
	}
	switch a[2] {
	case optionReuse:
		return p.writeSockOptU32(a, uint32(truth(b.reuse))*optionReuse), true
	case optionShare:
		return p.writeSockOptU32(a, uint32(truth(b.reusePort))*optionShare), true
	case optionNoSignal:
		return p.writeSockOptU32(a, uint32(truth(f.noSigpipe))), true
	case optionRestrictions:
		return p.writeSockOptU32(a, f.sock.restrictionsSaid()), true
	}
	return 0, false
}

func (b *localBase) setsockoptCommon(p *Process, f *socketFD, a []uint64, sends int) (int64, bool) {
	// XNU setsockopt checks a null value before dispatching to sosetopt.
	if a[3] == 0 && a[4] != 0 {
		return -eFAULT, true
	}
	if f.sock.cantSend && f.sock.cantReceive && !b.optionsWhenShut {
		return -eINVAL, true
	}
	switch {
	case a[1] == levelSocket && a[2] == optionRestrictions:
		return p.restrict(f.sock, a), true
	case a[1] == levelSocket && a[2] == optionExtensions:
		// SO_NP_EXTENSIONS (struct so_np_extensions: flags and which of them are meant), as
		// measured on macOS 27.2.1 of stream and datagram sockets of the local domain
		// (tests/kernel/sockets/npx.c): fewer than eight bytes, or a flag meant that is not
		// the one there is, is EINVAL; the one there is (SONPX_SETOPTSHUT) lets options be
		// set after the socket was shut down, which is otherwise EINVAL, this one too.
		if a[4] < 8 || p.u32(a[3]+4)&^1 != 0 {
			return -eINVAL, true
		}
		if p.u32(a[3]+4)&1 != 0 {
			b.optionsWhenShut = p.u32(a[3])&1 != 0
		}
		return 0, true
	case a[1] == levelSocket && a[2] == optionSendLeast:
		// The least room it wants before it is written to, which rsync sets: as measured, no
		// more than a socket holds, and at least one byte. XNU sooptcopyin takes
		// the first integer from a longer value.
		if a[4] < 4 || int32(p.u32(a[3])) < 1 {
			return -eINVAL, true
		}
		maxRoom := socketSize
		if sends != 0 {
			maxRoom = sends
		}
		b.least = min(int(p.u32(a[3])), maxRoom)
		if l := f.sock.local(); l != nil {
			// sosetopt uses the peer's receive sbspace for a connected
			// UNIX stream, even when the requested low water is unchanged.
			if !l.lone && !f.sock.peer.gone {
				if peer := f.sock.peer.local(); peer != nil && !peer.flushed {
					if _, _, known := peer.bufferUsage(p.m, f.sock.peer); !known {
						p.unimplemented("SO_SNDLOWAT with unknown local stream mbuf layout", a)
						return -eNOSYS, true
					}
				}
			}
			if l.peerSpace(f.sock) >= b.least {
				f.sock.wakeIO(p, false, true)
			}
		}
		p.socketChanged(f.sock)
		return 0, true
	case a[1] == levelSocket && a[2] == optionReuse:
		// SO_REUSEADDR on AF_UNIX stream/datagram sockets (rpcbind, cupsd): XNU's
		// setsockopt checks NULL optval with nonzero optlen (EFAULT) before
		// sooptcopyin checks optlen < 4 (EINVAL) and reads the first 4 bytes;
		// uipc_bind still returns EADDRINUSE on an existing path. Measured on macOS 27.2.1.
		if a[4] < 4 {
			return -eINVAL, true
		}
		b.reuse = p.u32(a[3]) != 0
		return 0, true
	case a[1] == levelSocket && a[2] == optionShare:
		// SO_REUSEPORT of a local socket (libcups sets it on the one it connects to cupsd by):
		// kept and said back as 512, as measured of a stream socket, a datagram socket and one
		// of a pair; what is refused is as of SO_REUSEADDR, the two being one case in the source.
		if a[4] < 4 {
			return -eINVAL, true
		}
		b.reusePort = p.u32(a[3]) != 0
		return 0, true
	case a[1] == levelTCP && a[2] == 1 && a[4] == 4:
		// TCP_NODELAY of a local socket, which libcups sets too: EOPNOTSUPP, as measured of all
		// three kinds.
		return -eOPNOTSUPP, true
	case a[1] == levelSocket && a[2] == optionNoSignal:
		if a[4] < 4 {
			return -eINVAL, true
		}
		f.noSigpipe = p.u32(a[3]) != 0
		return 0, true
	}
	return 0, false
}

func (b *localBase) localIoctl(p *Process, f *socketFD, avail uint32, a []uint64) int64 {
	if n := uint32(a[1]); n == ioctlDeviceKind || n == ioctlGetTerm || n == ioctlGetSize {
		return -eOPNOTSUPP
	}
	switch uint32(a[1]) {
	case ioctlAvailable:
		p.write(a[2], le32(avail))
		return 0
	case ioctlNonblock:
		f.setNonblock(p, a[2])
		return 0
	}
	return -eNOTTY
}

type localStream struct {
	baseProto
	localBase
	lone                 bool
	listening            bool
	backlog              int
	pending              []*socket
	sends                int
	receiveLow           int // SO_RCVLOWAT, zero until set or after SHUT_RD
	rights               []*rights
	buffers              streamBuffers
	sendMBDelta          int // sb_mbmax adjustment for SO_SNDBUF with outstanding data
	sendMBUnknown        bool
	peerCred, listenCred []byte
	defunct              bool
}

func newLocalStreamSocket(pair *socketPair, second, lone bool) *socket {
	return &socket{
		proto:  &localStream{lone: lone},
		pair:   pair,
		second: second,
	}
}

func (l *localStream) local() *localStream { return l }

// sendLeast is that room: what was set, or what a socket has at first.
func (l *localStream) sendLeast() int {
	if l.least != 0 {
		return l.least
	}
	return socketLeast
}

func (l *localStream) receiveLeast() int {
	if l.flushed {
		return l.receiveLow
	}
	return max(l.receiveLow, 1)
}

// size is one of a socket's two sizes: what it was set to, or what a socket is made with.
func (l *localStream) size(set int) int {
	if set != 0 {
		return set
	}
	return socketSize
}

// space is how much can be sent from a socket before the other has received any: as much as
// the sender's own size for sending, whatever the other's for receiving, as measured.
// What came beside the bytes takes room too until it is received, as measured: a descriptor
// sent with all a socket holds leaves 16 bytes unsent.
func (l *localStream) space(s *socket) int {
	room := l.size(l.sends) - len(s.peer.data)
	if pl := s.peer.local(); pl != nil {
		for _, r := range pl.rights {
			room -= r.size
		}
	}
	return room
}

func (l *localStream) peerSpace(s *socket) int {
	if l.lone || s.peer.gone || s.peer.local() == nil {
		return l.size(l.sends)
	}
	peer := s.peer.local()
	if peer.flushed {
		return 0
	}
	high := peer.size(peer.takes)
	room := high - (l.size(l.sends) - l.space(s))
	// limit(diverge): Until the queued writes are expanded into mbufs, EVFILT_WRITE uses only the byte limit. SO_SNDLOWAT expands them before checking space.
	memory := 8 * high
	for _, mb := range peer.buffers.Mbufs {
		memory -= mb.Charge
	}
	return max(0, min(room, memory))
}

func (l *localStream) told(s *socket, filter int16) uint64 {
	return s.told[truth(filter == filterWrite)]
}

func (l *localStream) discardRights(p *Process) {
	rights := l.rights
	l.rights = nil
	for _, r := range rights {
		r.discard(p)
	}
}

func (l *localStream) close(p *Process, s *socket, _ bool) {
	l.discardRights(p)
	// Those who connected to one that listened and were never accepted have nobody now.
	for _, end := range l.pending {
		end.local().discardRights(p)
		end.gone, end.cantSend, end.cantReceive = true, true, true
		end.peer.cantSend, end.peer.cantReceive = true, true
		end.peer.wakeIO(p, true, true)
		p.socketChanged(end)
	}
	l.pending, l.listening = nil, false
	s.closePair(p)
}

func (l *localStream) writeUnreadable(p *Process, f *socketFD, a []uint64) int64 {
	if l.lone {
		return -eNOTCONN
	}
	if f.sock.cantSend {
		return p.brokenPipe(f, false)
	}
	return 0
}

func (l *localStream) bind(p *Process, s *socket, a []uint64) int64 {
	return p.bindLocal(s, &l.localBase, a)
}

func (l *localStream) listen(p *Process, s *socket, a []uint64) int64 {
	switch {
	case !l.lone && !s.peer.gone:
		return -eINVAL
	case s.restrictions&restrictIn != 0: // before the name is looked at (solisten), as measured
		return -ePERM
	case !l.bound:
		return -eINVAL
	}
	l.listening, l.backlog = true, clampBacklog(int(int32(a[1])))
	l.listenCred = p.credentials() // each time it is told to: from the source (unp_listen)
	return 0
}

func clampBacklog(backlog int) int {
	if backlog <= 0 || backlog > mostWaiting {
		return mostWaiting
	}
	return backlog
}

func acceptWait(p *Process, f *socketFD, listening bool, a []uint64) int64 {
	if !listening {
		return -eINVAL
	}
	op := &pipeOp{f: f, accepting: true, address: a[1], length: a[2]}
	if r, ok := p.tryAccept(op); ok {
		return r
	}
	if f.flags&flagNonblock != 0 {
		return -eAGAIN
	}
	p.current.pipeOp = op
	p.wait(waitPipe, f.sock.pair.id, time.Time{}, result{})
	return 0
}

func (l *localStream) accept(p *Process, f *socketFD, a []uint64) int64 {
	return acceptWait(p, f, l.listening, a)
}

func (l *localStream) tryAccept(p *Process, op *pipeOp) (int64, bool) {
	f := op.f.(*socketFD)
	s := f.sock
	switch {
	case !l.listening: // closed by another thread meanwhile: from the source, not measured
		return -eCONNABORTED, true
	case len(l.pending) == 0:
		return 0, false
	}
	end := l.pending[0]
	l.pending = l.pending[1:]
	s.lastPID, end.lastPID = p.pid, p.pid
	if p.full() {
		// With no descriptor to give, the one that waited is let go, by the source: who
		// connected finds the other end gone.
		end.gone, end.cantSend, end.cantReceive = true, true, true
		end.peer.cantSend, end.peer.cantReceive = true, true
		end.peer.wakeIO(p, true, true)
		p.socketChanged(end)
		return -eMFILE, true
	}
	const readWrite = 2 // O_RDWR
	// sonewconn copied the owner at connect. accept synchronizes
	// SS_ASYNC with the listener's current file flags (asyncaccept.c).
	accepted := newSocketFD(end, readWrite|f.flags&flagNonblock)
	accepted.setAsync(f.flags&flagAsync != 0)
	accepted.noSigpipe = f.noSigpipe
	n := p.newFD(accepted)
	if op.address != 0 && op.length != 0 {
		p.socketName([]uint64{0, op.address, op.length}, end.peer.local().name)
	}
	p.socketChanged(s)
	return int64(n), true
}

func (l *localStream) connect(p *Process, f *socketFD, a []uint64) int64 {
	s := f.sock
	path, _, errno := p.localPath(a[1], a[2], false) // the address is looked at first, by the source
	switch {
	case errno != 0:
		return errno
	case l.listening:
		return -eOPNOTSUPP
	case s.restrictions&restrictOut != 0: // before anything is looked for at the name (soconnectlock), as measured
		return -ePERM
	case !l.lone:
		return -eISCONN
	}
	if p.m.cfg.Network && (path == "/var/run/mDNSResponder" || path == "/private/var/run/mDNSResponder") {
		// Names are answered by the release's mDNSResponder, where launchd listens for it, on a
		// machine with the network card, whose name server its queries reach; otherwise by
		// the stand-in (dns.go).
		// Only where nothing is at the name: another failure (no permission, not a socket) is
		// the caller's to see.
		if !p.m.hasCard() {
			return p.dnsConnect(s)
		}
	}
	to, errno := p.localSocketAt(path)
	if errno == -eNOENT && p.m.cfg.Network && p.m.hasCard() && (path == "/var/run/mDNSResponder" || path == "/private/var/run/mDNSResponder") {
		return p.dnsConnect(s)
	}
	if errno != 0 {
		return errno
	}
	if dg, ok := to.proto.(*datagrams); ok {
		if dg.closed { // nobody has it, which is said first, by the source
			return -eCONNREFUSED
		}
		return -ePROTOTYPE // a socket of another kind, as measured
	}
	tl := to.local()
	if tl == nil || !tl.listening || len(tl.pending) >= tl.backlog { // as many wait as may, as measured
		return -eCONNREFUSED
	}
	end := &socket{ // with the sizes and SO_REUSEADDR of the one that listens, as measured
		proto: &localStream{
			localBase: localBase{name: tl.name, takes: tl.takes, reuse: tl.reuse},
			sends:     tl.sends,
			peerCred:  p.credentials(),
		},
		pair:       s.pair,
		second:     true,
		peer:       s,
		lastPID:    to.lastPID,
		privileged: to.privileged,
		draining:   to.draining, // sonewconn copies the listener state at connect
		ioOwner:    to.ioOwner,
	}
	s.peer, l.lone = end, false
	l.peerCred = tl.listenCred
	tl.pending = append(tl.pending, end)
	p.m.socketAsked(p, to)
	to.wakeIO(p, true, false)
	s.wakeIO(p, false, true)
	p.socketChanged(to)
	p.socketChanged(s) // it can be written now, to who watches for that
	return 0
}

// sosend rejects EOR before sosendcheck tests the connection. uipc_send
// rejects out-of-band data after those checks. See rightsedge.c.
func (l *localStream) sendCheck(p *Process, f *socketFD, flags uint64) int64 {
	switch {
	case flags&messageEOR != 0:
		return -eINVAL
	case l.lone:
		return -eNOTCONN
	case f.sock.cantSend:
		return p.brokenPipe(f, flags&messageNoSignal != 0)
	case flags&messageOOB != 0:
		return -eOPNOTSUPP
	}
	return 0
}

func (l *localStream) send(p *Process, f *socketFD, data []byte, flags uint64, written bool) int64 {
	if errno := l.sendCheck(p, f, flags); errno != 0 {
		return errno
	}
	return p.sendOp(&pipeOp{f: f, data: data, sending: true, flags: flags}, written)
}

// connectAddress is getsockaddr and getsockaddr_s, by which connect reads the address it is
// given before the socket is looked at, as measured of a TCP socket that listens, is
// connecting or is connected: no address is EINVAL but where it is longer than a
// sockaddr_storage, and is then read from where it is not.
func connectAddress(p *Process, addr uint64, size uint32) int64 {
	if addr == 0 {
		switch {
		case size > mostOfAddress:
			return -eNAMETOOLONG
		case size > 128:
			return -eFAULT
		}
		return -eINVAL
	}
	return streamDestination(p, addr, size)
}

// XNU sendit copies in the address before uipc_send uses the connected
// stream peer regardless of the supplied destination.
func streamDestination(p *Process, addr uint64, size uint32) int64 {
	if addr != 0 {
		switch {
		case size < 2:
			return -eINVAL
		case size > mostOfAddress:
			return -eNAMETOOLONG
		case !p.readableAll(addr, uint64(size)):
			return -eFAULT
		}
	}
	return 0
}

func (l *localStream) sendto(p *Process, f *socketFD, a []uint64) int64 {
	if a[3]&messageSkipFilter != 0 {
		return -ePERM
	}
	if errno := streamDestination(p, a[4], uint32(a[5])); errno != 0 {
		return errno
	}
	return p.socketSend(f, p.read(a[1], a[2]), a[3], false)
}

func (l *localStream) sendmsg(p *Process, f *socketFD, h messageHeader, a []uint64) int64 {
	if a[2]&messageSkipFilter != 0 {
		return -ePERM
	}
	if errno := streamDestination(p, h.name, h.nameSize); errno != 0 {
		return errno
	}
	if errno := l.sendCheck(p, f, a[2]); errno != 0 {
		return errno
	}
	data := p.readMessage(h)
	op := &pipeOp{f: f, data: data, sending: true, flags: a[2]}
	with, errno := p.sendRights(h, a)
	if errno != 0 {
		return errno
	}
	if with != nil {
		op.files, op.besideSize = with.files, with.size
	}
	return p.sendOp(op, false)
}

func (l *localStream) trySend(p *Process, op *pipeOp) (int64, bool) {
	s := op.f.(*socketFD).sock
	if s.cantSend {
		for _, file := range op.files { // they go nowhere
			p.dropFD(file)
		}
		op.files = nil
		return p.brokenPipe(op.f, op.flags&messageNoSignal != 0), true
	}
	if len(op.data) == 0 && op.besideSize == 0 && !s.peer.cantReceive {
		// Even an empty write wakes the peer without queueing data.
		s.peer.notifyIO(p)
	}
	for len(op.data) > 0 || op.besideSize != 0 {
		// sosendcheck tests the low water mark before subtracting control
		// space. The first send can therefore contain less than the low
		// water mark in data (including none).
		space := l.space(s)
		if op.besideSize > space {
			for _, file := range op.files {
				p.dropFD(file)
			}
			return -eMSGSIZE, true
		}
		if space < len(op.data)+op.besideSize && space < l.sendLeast() {
			return 0, false
		}
		control := op.besideSize
		if op.besideSize != 0 {
			pl := s.peer.local()
			if pl.flushed {
				for _, file := range op.files {
					p.dropFD(file)
				}
				return -eINVAL, true
			}
			pl.rights = append(pl.rights, &rights{at: len(s.peer.data), files: op.files, size: op.besideSize})
			space -= op.besideSize
			op.files, op.besideSize = nil, 0
		}
		n := min(space, len(op.data))
		if pl := s.peer.local(); pl != nil {
			if s.peer.cantReceive {
				pl.buffers = streamBuffers{}
			} else {
				pl.buffers.add(p.m, n, control)
			}
		}
		if !s.peer.cantReceive {
			s.peer.data = append(s.peer.data, op.data[:n]...)
			s.peer.wakeIO(p, true, false)
		}
		op.data, op.done = op.data[n:], op.done+int64(n)
		p.socketChanged(s)
		if s.cantSend { // whoever that woke has closed the other
			return p.brokenPipe(op.f, op.flags&messageNoSignal != 0), true
		}
	}
	return op.done, true
}

func (l *localStream) recvfrom(p *Process, f *socketFD, a []uint64) int64 {
	if a[5] != 0 && !p.readableAll(a[5], 4) {
		return -eFAULT
	}
	return recvfromWithAddr(p, f, a)
}

func (l *localStream) receive(p *Process, f *socketFD, op *pipeOp) int64 {
	if op.flags&messageOOB != 0 {
		return -eOPNOTSUPP
	}
	if l.lone {
		return -eNOTCONN
	}
	waits := f.flags&flagNonblock == 0 && op.flags&(messageDontWait|messageNBIO) == 0
	return p.receiveOp(op, waits)
}

func (l *localStream) tryReceive(p *Process, op *pipeOp) (int64, bool) {
	s := op.f.(*socketFD).sock
	// Each control record starts a new message, including a header with
	// no descriptors. MSG_WAITALL may not cross the next record boundary.
	there := len(s.data)
	var with *rights
	if len(l.rights) > 0 {
		if l.rights[0].at > 0 {
			there = l.rights[0].at
		} else {
			with = l.rights[0]
			if len(l.rights) > 1 {
				there = l.rights[1].at
			}
		}
	}
	const waitStream = 0x200 // MSG_WAITSTREAM
	waitAll := op.flags&(messageWaitAll|waitStream) != 0
	peek := op.flags&messagePeek != 0
	// XNU so_should_wait counts control bytes, but only waits before
	// the first copy and only if there is no following record. A small
	// request can be satisfied below SO_RCVLOWAT. MSG_DONTWAIT bypasses
	// the threshold, whereas O_NONBLOCK returns EAGAIN below it.
	singleRecord := len(l.rights) == 0 || len(l.rights) == 1 && with != nil
	started := op.done != 0 || len(op.beside) != 0
	if started && with != nil {
		// A control record arrived while waiting for more data. Leave
		// it and its descriptors for the next receive (localwait.c).
		return p.received(op), true
	}
	if !started && !s.cantReceive && singleRecord {
		available := there
		if with != nil {
			available += with.size
		}
		if op.flags&messageDontWait == 0 && uint64(available) < op.room &&
			(available < l.receiveLeast() || op.flags&messageWaitAll != 0 && op.room <= uint64(l.size(l.takes))) {
			return 0, false
		}
	}
	if with != nil {
		if !peek {
			l.rights = l.rights[1:]
		}
		if err := p.takeRights(op, with); err != 0 {
			l.buffers.take(0, with, len(s.data) == 0 && len(l.rights) == 0)
			s.peer.wakeIO(p, false, true)
			p.socketChanged(s)
			return err, true
		}
	}
	n := min(uint64(there), op.room-uint64(op.done))
	if n > 0 || with != nil {
		p.put(op, s.data[:n])
		op.done += int64(n)
		if peek {
			// soreceive's second wait resumes at the head of a queue
			// which a peek left intact. A control mbuf at the head or
			// a following record prevents replay (localwait.c).
			if waitAll && !s.cantReceive && len(l.rights) == 0 {
				for n > 0 && uint64(op.done) < op.room {
					n = min(n, op.room-uint64(op.done))
					p.put(op, s.data[:n])
					op.done += int64(n)
				}
			}
			return p.received(op), true
		}
		s.data = s.data[n:]
		l.buffers.take(int(n), with, len(s.data) == 0 && len(l.rights) == 0)
		s.peer.wakeIO(p, false, true)
		for _, r := range l.rights {
			r.at -= int(n)
		}
		boundary := len(l.rights) > 0 && l.rights[0].at == 0
		p.socketChanged(s)
		if boundary || (with != nil && !waitAll) {
			return p.received(op), true
		}
	}
	if uint64(op.done) == op.room || op.done > 0 && !waitAll || s.cantReceive {
		return p.received(op), true
	}
	return 0, false
}

func (l *localStream) shutdown(p *Process, s *socket, a []uint64) int64 {
	const sending = 1 // SHUT_WR
	switch {
	case l.lone && uint64(int64(int32(a[1]))) <= 2: // connected to nobody: from the source (soshutdown), not measured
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
		for _, r := range l.rights {
			for _, rf := range r.files {
				p.dropFD(rf)
			}
		}
		l.rights = nil
		l.flushReceive()
		l.receiveLow = 0
		s.cantReceive = true
		s.wakeIO(p, true, false)
	}
	if how != 0 {
		if s.cantSend {
			if how == 2 {
				p.socketChanged(s)
			}
			return -eNOTCONN
		}
		s.cantSend, s.peer.cantReceive = true, true
		s.wakeIO(p, false, true)
		s.peer.wakeIO(p, true, false)
	}
	p.socketChanged(s)
	return 0
}

func (l *localStream) peerPID(s *socket) ([]byte, int64) {
	other := s.peer
	if l.lone {
		other = nil
	}
	if other == nil || other.gone {
		return nil, -eNOTCONN
	}
	return le32(other.lastPID), 0
}

func (l *localStream) peerCredentials() ([]byte, int64) {
	if l.peerCred == nil {
		return nil, -eNOTCONN
	}
	return l.peerCred, 0
}

func (l *localStream) getsockopt(p *Process, f *socketFD, a []uint64) int64 {
	s := f.sock
	if ret, ok := l.getsockoptCommon(p, f, a, l.peerCredentials, func() ([]byte, int64) { return l.peerPID(s) }); ok {
		return ret
	}
	var value uint32
	switch a[2] {
	case optionSendSize:
		value = uint32(l.size(l.sends))
	case optionReceiveSize:
		value = uint32(l.size(l.takes))
		if l.flushed {
			value = uint32(l.takes)
		}
	case optionSendLeast:
		value = uint32(l.sendLeast())
	case optionReceiveLeast:
		value = uint32(l.receiveLeast())
	case optionError: // nothing here goes wrong with a pair
	case optionType:
		value = socketStream
	case optionToRead:
		value = uint32(len(s.data))
	case optionToSend: // what was sent waits in the other, not in this one
	case optionDefunct:
		value = uint32(truth(l.defunct))
	default:
		p.unimplemented("getsockopt of an option that was not measured", a)
		return -eNOSYS
	}
	return p.writeSockOptU32(a, value)
}

// XNU sbreserve clamps an oversized request, but fails when the buffer
// is already at the limit. An exact request for the limit still succeeds.
// limit(diverge): Local sockets use XNU's default SB_MAX (8 MiB), measured on macOS. A smaller mbuf pool can reduce this cap, unmeasured on iOS.
func (p *Process) localBufferSize(a []uint64, current int) (int, int64) {
	const maximum = 8 << 20
	if a[4] < 4 {
		return 0, -eINVAL
	}
	size := int(int32(p.u32(a[3])))
	switch {
	case size < 1:
		return 0, -eINVAL
	case size > maximum && current == maximum:
		return 0, -eNOBUFS
	}
	return min(size, maximum), 0
}

func (l *localStream) setsockopt(p *Process, f *socketFD, a []uint64) int64 {
	if ret, ok := l.setsockoptCommon(p, f, a, l.size(l.sends)); ok {
		return ret
	}
	switch {
	case a[1] == levelSocket && (a[2] == optionSendSize || a[2] == optionReceiveSize):
		// uipc_send deducts queued bytes from sb_hiwat. SO_SNDBUF
		// replaces that remaining space, while getsockopt returns
		// the total including the bytes already held by the peer.
		current, queued := l.takes, 0
		if a[2] == optionSendSize {
			current = l.size(l.sends)
			if f.sock.peer != nil {
				current = l.space(f.sock)
				queued = l.size(l.sends) - current
			}
		}
		size, errno := p.localBufferSize(a, current)
		if errno != 0 {
			return errno
		}
		if a[2] == optionSendSize {
			l.sends = size + queued
			l.sendMBDelta, l.sendMBUnknown = 0, false
			if peer := f.sock.peer; peer != nil && peer.local() != nil {
				_, memory, known := peer.local().bufferUsage(p.m, peer)
				l.sendMBDelta, l.sendMBUnknown = memory-8*queued, !known
			}
			if l.sendLeast() > size {
				l.least = size
			}
			p.socketChanged(f.sock)
		} else {
			l.takes = size
			l.receiveLow = min(l.receiveLow, size)
		}
		return 0
	case a[1] == levelSocket && a[2] == optionReceiveLeast:
		if a[4] < 4 {
			return -eINVAL
		}
		low := int(int32(p.u32(a[3])))
		if low < 1 {
			return -eINVAL
		}
		high := l.size(l.takes)
		if l.flushed {
			high = l.takes
		}
		// A local stream does not wake a blocked read merely because
		// the threshold was lowered. The next write rechecks it.
		l.receiveLow = min(low, high)
		return 0
	case a[1] == levelSocket && a[2] == optionDefunct:
		if a[4] < 4 {
			return -eINVAL
		}
		if p.u32(a[3]) == 0 && p.uid != 0 {
			return -ePERM
		}
		// That the kernel may take the socket from a process it puts to sleep (SO_DEFUNCTOK),
		// which libsystem_dnssd says of its own: kept and said back, as measured; nothing here
		// puts a process to sleep.
		l.defunct = p.u32(a[3]) != 0
		return 0
	}
	p.unimplemented("setsockopt of an option that was not measured", a)
	return -eNOSYS
}

func (l *localStream) getpeername(p *Process, s *socket, a []uint64) int64 {
	if l.lone { // connected to nobody, as measured
		return -eNOTCONN
	}
	if s.cantSend && s.cantReceive {
		return -eINVAL
	}
	var peerName []byte
	if pl := s.peer.local(); pl != nil {
		peerName = pl.name
	}
	return p.socketName(a, peerName)
}

func (l *localStream) ioctl(p *Process, f *socketFD, a []uint64) int64 {
	return l.localIoctl(p, f, uint32(len(f.sock.data)), a)
}

func (l *localStream) stat(p *Process, f *socketFD) []byte {
	return f.sock.basicStat(p, uint32(l.size(l.sends)))
}

func (l *localStream) ready(s *socket, sending bool) bool {
	if l.lone {
		// One that listens can be read when someone has connected and waits to be accepted,
		// as measured; one connected to nobody can be neither read nor written, by the
		// kernel's source (soreadable and sowriteable want a connection of a stream socket).
		return !sending && len(l.pending) > 0
	}
	if sending {
		return s.cantSend || l.space(s) >= l.sendLeast()
	}
	available := len(s.data)
	for _, r := range l.rights {
		available += r.size
	}
	return available >= l.receiveLeast() || s.cantReceive
}

func (l *localStream) filtered(s *socket, filter int16, least int64) (int64, bool, int64, bool) {
	if l.lone {
		if filter == filterRead { // of one that listens: how many wait to be accepted
			return int64(len(l.pending)), false, 1, true
		}
		return 0, false, 1, true // nothing can be sent to nobody
	}
	if filter == filterRead {
		// filt_soread_common tests control and data bytes together but
		// reports only data bytes to the reader.
		least = min(max(least, int64(l.receiveLeast())), int64(l.size(l.takes)))
		for _, r := range l.rights {
			least -= int64(r.size)
		}
		return int64(len(s.data)), s.cantReceive, max(least, 0), true
	}
	space := l.space(s)
	if !s.cantSend {
		// filt_sowrite_common limits data by both socket buffers.
		space = min(space, l.peerSpace(s))
	}
	return int64(space), s.cantSend, int64(l.sendLeast()), true
}

// localSocket is socket(AF_UNIX, SOCK_STREAM, 0): a socket connected to nobody. It has for its
// other end one that is nobody's until it is connected.
func (p *Process) localSocket(datagram bool) int64 {
	if p.full() {
		return -eMFILE
	}
	p.m.pipes++
	pair := &socketPair{id: p.m.pipes}
	nobody := &socket{pair: pair, second: true}
	var one *socket
	if datagram {
		one = newDatagramSocket(pair)
	} else {
		one = newLocalStreamSocket(pair, false, true)
	}
	one.privileged = p.uid == 0
	one.peer, nobody.peer = nobody, one
	const readWrite = 2 // O_RDWR
	return int64(p.newFD(newSocketFD(one, readWrite)))
}

// XNU bind rejects a null address first. Connect uses getsockaddr_s
// through sizeof(sockaddr_storage), then getsockaddr with copyin.
// unp_bind and unp_connect check the family before the path length.
func (p *Process) localPath(addr, size uint64, binding bool) (string, []byte, int64) {
	switch {
	case addr == 0 && binding:
		return "", nil, -eDESTADDRREQ
	case size > mostOfAddress:
		return "", nil, -eNAMETOOLONG
	case size < 2 || addr == 0 && size <= 128:
		return "", nil, -eINVAL
	}
	return localPathBytes(p.read(addr, size))
}

func localPathBytes(given []byte) (string, []byte, int64) {
	size := len(given)
	if given[1] != domainLocal && given[1] != 0 {
		return "", nil, -eAFNOSUPPORT
	}
	if size == 2 {
		return "", nil, -eINVAL
	}
	given[0] = byte(size)
	path := given[2:]
	if end := bytes.IndexByte(path, 0); end >= 0 {
		path = path[:end]
	}
	return string(path), given, 0
}

// localSocketAt follows unp_connect in bsd/kern/uipc_usrreq.c for both
// streams and datagrams. Check KAUTH_VNODE_WRITE_DATA after recognizing a
// socket but before checking its type and listener.
// The order and the owner's mode bits were measured in localperm.c.
func (p *Process) localSocketAt(path string) (*socket, int64) {
	t, ok := p.resolve(path)
	if !ok {
		return nil, -eNOENT
	}
	if t.root == nil {
		return nil, -eNOTSOCK
	}
	var to *socket
	info, errno := p.describe(hostFD, t.path, 0, nil, func(st *syscall.Stat_t) error {
		if err := t.statRaw(true, st); err != nil {
			return err
		}
		to = p.m.sockets[hostFileOf(st)]
		return nil
	})
	switch {
	case errno != 0:
		return nil, errno
	case to == nil:
		return nil, -eNOTSOCK
	case !p.permits(info, 2):
		return nil, -eACCES
	}
	return to, 0
}

// bindLocal gives a local stream or datagram socket a filesystem path name.
func (p *Process) bindLocal(s *socket, b *localBase, a []uint64) int64 {
	path, given, errno := p.localPath(a[1], a[2], true)
	switch {
	case errno != 0:
		return errno
	case b.bound || s.cantSend && s.cantReceive:
		return -eINVAL
	case path == "":
		return -eNOENT // namei sees the empty string, including a leading NUL.
	}
	t, ok := p.writableTarget(path)
	if !ok {
		return p.notMade(path, -eADDRINUSE, false)
	}
	if errno := p.mayAdd(t, path, false); errno != 0 {
		return errno
	}
	defer p.aclParentWrite(t)()
	if errno := t.ensureParentUpper(p); errno != nil {
		return hostErrno(errno)
	}
	if t.mt.hasOverlay() { // a name only in the base is one the host does not see
		if _, err := t.lstat(); err == nil {
			return -eADDRINUSE
		}
	}
	h, err := openInRoot(t.root, t.rel, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY, 0o600)
	if err != nil {
		if errno := hostErrno(err); errno != -eEXIST {
			return errno
		}
		return -eADDRINUSE
	}
	if t.mt.hasOverlay() {
		t.mt.clearWhiteout(t.rel)
	}
	defer syscall.Close(h)
	var st syscall.Stat_t
	if err := syscall.Fstat(h, &st); err != nil {
		return hostErrno(err)
	}
	p.m.sockets[hostFileOf(&st)] = s
	b.name, b.bound = given, true
	p.created(t)
	return hostCall(syscall.Fchmod(h, 0o777&^p.umask()))
}

// sysBind is bind(socket, address, its size): the socket is given a name, a file that is made
// for it and may not be there already (EADDRINUSE, whatever is there). One that has a name is
// given no other (EINVAL), as measured. The file's mode is what the process's mask leaves of
// all permissions, as measured. Not measured: a name outside the home and the mounts, where
// nothing can be made here (EACCES, as for a named pipe), and binding one of a pair, which stops.
func sysBind(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	f.sock.usedBy(p)
	return f.sock.proto.bind(p, f.sock, a)
}

// sysListen is listen(socket, how many may wait): one with a name takes those who connect to
// it from then on. One with no name is refused (EINVAL), as measured. How many may wait is at
// most 128, and that when none or less is said, by the source; as many as that and no more
// may wait, as measured.
func sysListen(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	f.sock.usedBy(p)
	return f.sock.proto.listen(p, f.sock, a)
}

// sysConnect is connect(socket, address, its size) to the socket bound to a path that listens
// there: an end is made for the one that listens to accept, and the two are connected at once,
// accepted or not, as measured. As measured: ENOENT of a path that is not there, ECONNREFUSED
// of a socket that does not listen or has been closed or has a full backlog, EISCONN of one
// connected already, ENOTSOCK of a regular file. From the source, not measured: EOPNOTSUPP
// of a socket that itself listens.
func sysConnect(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	f.sock.usedBy(p)
	return f.sock.proto.connect(p, f, a)
}

// sysAccept is accept(socket, where the address of who connected goes, its size): a new
// descriptor for the end made for the one that connected first and was not yet accepted. With
// nobody there it waits, or for one that does not wait is EAGAIN; of a socket that does not
// listen it is EINVAL, as measured. The new descriptor waits or not as the one that listens
// does, by the source.
func sysAccept(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	if a[1] != 0 {
		p.u32(a[2]) // where the address's size is said is read before anything else, by the source
	}
	return f.sock.proto.accept(p, f, a)
}

// tryAccept gives the first that waits a descriptor, if any does.
func (p *Process) tryAccept(op *pipeOp) (int64, bool) {
	return op.f.(*socketFD).sock.proto.tryAccept(p, op)
}
