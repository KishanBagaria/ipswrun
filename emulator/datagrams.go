package emulator

import "time"

// Datagram sockets of the local domain: each send is one message, received whole or cut short,
// to the other of a pair, to the socket it was connected to, or to the one bound to a path it
// names. As the kernel's source has them (uipc_send, unp_connect, unp_disconnect and unp_drop
// in bsd/kern/uipc_usrreq.c; sosend, soreceive and soconnectlock in uipc_socket.c; sbappendaddr
// in uipc_socket2.c) and as measured on macOS 27.2.1 (tests/kernel/sockets/localdgram.c).
//
// A queue uses both a byte budget and an mbuf budget. datagrambuffers.go
// reads the release's inline payload capacity. Where the layout is unknown,
// use bounds on the mbuf charge and stop when they disagree on admission.

const (
	datagramMost        = 2048   // the default limit for one message (SO_SNDBUF)
	datagramRoom        = 4096   // the bytes a socket holds, addresses counted (SO_RCVBUF)
	bufferLeast         = 256    // what a buffer takes at least, of the two sizes the source has
	bufferMost          = 512    // and at most
	clusterSize         = 2048   // the larger buffer for many bytes
	messageShort        = 0x10   // MSG_TRUNC: the message was longer than the room for it
	optionDatagramCount = 0x1112 // SO_NUMRCVPKT

	eCONNRESET = 54
	eNOBUFS    = 55
)

// datagrams is what a datagram socket has: the messages that wait to be received, with how
// many bytes they and their senders' addresses come to; the socket it sends to when none is
// named, and those that send to it so; that something went wrong it has yet to say (the one it
// was connected to closed); and that it is closed itself, its name perhaps still there.
type datagrams struct {
	baseProto
	localBase
	messages    []datagram
	sends       int
	sendTimeout time.Duration
	bytes       int
	layout      mbufLayout
	memory      int // allocated receive memory
	to          *socket
	from        []*socket
	reset       bool
	closed      bool
}

func newDatagramSocket(pair *socketPair) *socket {
	return &socket{proto: &datagrams{}, pair: pair}
}

func (d *datagrams) close(p *Process, s *socket, _ bool) {
	p.datagramClosed(s)
	s.closePair(p)
}

func (d *datagrams) bind(p *Process, s *socket, a []uint64) int64 {
	return p.bindLocal(s, &d.localBase, a)
}

func (d *datagrams) connect(p *Process, f *socketFD, a []uint64) int64 {
	// One connected already is connected to nobody before the address is judged, by the
	// source, but for an address that cannot be read at all, and for one denied going out,
	// which stays connected (soconnectlock), as measured.
	if errno := connectAddress(p, a[1], uint32(a[2])); errno != 0 {
		return errno
	}
	if f.sock.restrictions&restrictOut != 0 {
		return -ePERM
	}
	f.sock.disconnect()
	path, _, errno := p.localPath(a[1], a[2], false)
	if errno != 0 {
		return errno
	}
	return p.datagramConnect(f.sock, path)
}

func (d *datagrams) send(p *Process, f *socketFD, data []byte, flags uint64, written bool) int64 {
	f.sock.lastPID = p.pid
	n, _ := p.sendDatagramRecord(&pipeOp{f: f, data: data, room: uint64(len(data)), flags: flags}, false)
	if written && n > 0 { // FWASWRITTEN in XNU sys_generic.c, unlike send(2)
		f.flags |= flagWritten
	}
	return n
}

func (*datagrams) sendto(p *Process, f *socketFD, a []uint64) int64 {
	return p.sendDatagramTo(f, a)
}

func (p *Process) sendDatagramTo(f *socketFD, a []uint64) int64 {
	if a[3]&messageSkipFilter != 0 {
		return -ePERM
	}
	f.sock.usedBy(p)
	size := uint32(a[5])
	if errno := streamDestination(p, a[4], size); errno != 0 {
		return errno
	}
	op := &pipeOp{f: f, flags: a[3], room: a[2], into: []stretch{{a[1], a[2]}}}
	if a[4] != 0 {
		op.from = p.read(a[4], uint64(size))
	}
	n, _ := p.sendDatagramRecord(op, false) // Without controls the record cannot wait.
	return n
}

func (d *datagrams) sendmsg(p *Process, f *socketFD, h messageHeader, a []uint64) int64 {
	return p.sendDatagramMessage(f, h, a[2], false)
}

// sendit saves the iovec, destination and control data before sosend
// can wait. The payload itself stays in guest memory until there is
// space. Local datagrams and UDP share these rules (udpspace.c).
func (p *Process) sendDatagramMessage(f *socketFD, h messageHeader, flags uint64, many bool) int64 {
	if flags&messageSkipFilter != 0 {
		return -ePERM
	}
	f.sock.usedBy(p)
	if errno := streamDestination(p, h.name, h.nameSize); errno != 0 {
		return errno
	}
	op := &pipeOp{f: f, sending: true, flags: flags, into: p.stretches(h)}
	for _, part := range op.into {
		if part.size > 1<<31-1-op.room {
			return -eINVAL
		}
		op.room += part.size
	}
	if h.name != 0 {
		op.from = p.read(h.name, uint64(h.nameSize))
	}
	control, errno := p.copyControl(h)
	if errno != 0 {
		return errno
	}
	op.beside = control
	return p.startDatagram(op, many)
}

func (p *Process) startDatagram(op *pipeOp, many bool) int64 {
	s := op.f.(*socketFD).sock
	if n, ok := p.sendDatagramRecord(op, many && sendsAtOnce(s)); ok {
		return n
	}
	if many {
		// Unconnected sendmsg_x uses sendit for each record and needs
		// the unsent portion of the list to continue after a wakeup.
		p.unimplemented("sendmsg_x that has to wait", nil)
		return -eNOSYS
	}
	waiter := p.current
	waiter.pipeOp, op.timed = op, waiter
	p.wait(waitPipe, s.pair.id, p.datagramSendDeadline(s), result{})
	waiter.expired = func() result {
		waiter.pipeOp = nil
		return result{x0: eAGAIN, carry: true}
	}
	return 0
}

func (p *Process) datagramSendDeadline(s *socket) time.Time {
	var timeout time.Duration
	if u := s.udpProto(); u != nil {
		timeout = u.gives[0]
	} else {
		timeout = s.proto.(*datagrams).sendTimeout
	}
	if timeout == 0 {
		return time.Time{}
	}
	return p.m.clock.now().Add(timeout)
}

func (d *datagrams) sendLimit() int {
	if d.sends == 0 {
		return datagramMost
	}
	return d.sends
}

func (d *datagrams) receive(p *Process, f *socketFD, op *pipeOp) int64 {
	return p.datagramReceive(f, op)
}

func (d *datagrams) recvfrom(p *Process, f *socketFD, a []uint64) int64 {
	return recvfromWithAddr(p, f, a)
}

func (d *datagrams) tryReceive(p *Process, op *pipeOp) (int64, bool) {
	return p.tryDatagram(op)
}

// soshutdownlock_final flushes the receive side first, even when a
// subsequent write shutdown fails. unp_shutdown only propagates EOF to
// stream peers. Measured on local socket pairs in localdgshutdown.c.
func (d *datagrams) shutdown(p *Process, s *socket, a []uint64) int64 {
	how := uint32(a[1])
	if how > 2 {
		return -eINVAL
	}
	if d.to == nil || (how != 1 && s.cantReceive) {
		return -eNOTCONN
	}
	if how != 1 {
		d.flushReceive()
		s.cantReceive = true
		d.discardQueue(p)
		s.wakeIO(p, true, false)
	}
	if how != 0 {
		if s.cantSend {
			if how == 2 {
				p.socketChanged(s)
			}
			return -eNOTCONN
		}
		s.cantSend = true
		s.wakeIO(p, false, true)
	}
	p.socketChanged(s)
	return 0
}

func (d *datagrams) peerPID() ([]byte, int64) {
	if d.to == nil || d.to.gone {
		return nil, -eNOTCONN
	}
	return le32(d.to.lastPID), 0
}

func (d *datagrams) peerCredentials() ([]byte, int64) {
	return nil, -eINVAL
}

func (d *datagrams) getsockopt(p *Process, f *socketFD, a []uint64) int64 {
	if ret, ok := d.getsockoptCommon(p, f, a, d.peerCredentials, d.peerPID); ok {
		return ret
	}
	var value uint32
	switch a[2] {
	case optionType:
		value = socketDatagram
	case optionError: // SO_ERROR reads and clears the pending error.
		value, d.reset = d.wrong(), false
	case optionSendSize:
		value = uint32(d.sendLimit())
	case optionSendTime:
		p.writeSockOptBytes(a, le64(uint64(d.sendTimeout/time.Second), uint64(d.sendTimeout%time.Second/time.Microsecond)))
		return 0
	case optionToRead: // SO_NREAD counts data in the first record only.
		if len(d.messages) != 0 {
			value = uint32(len(d.messages[0].data))
		}
	case optionDatagramCount:
		value = uint32(len(d.messages))
	case optionToSend: // uipc_send puts each record directly in the receiver's queue.
	case optionSendLeast:
		value = uint32(max(d.least, 1))
	case optionReceiveLeast:
		value = uint32(truth(!f.sock.cantReceive))
	case optionReceiveSize:
		value = datagramRoom
		if d.takes != 0 || f.sock.cantReceive {
			value = uint32(d.takes)
		}
	default:
		p.unimplemented("getsockopt of a local datagram option that was not measured", a)
		return -eNOSYS
	}
	return p.writeSockOptU32(a, value)
}

func (d *datagrams) setsockopt(p *Process, f *socketFD, a []uint64) int64 {
	if ret, ok := d.setsockoptCommon(p, f, a, d.sendLimit()); ok {
		if ret == 0 && a[2] == optionSendLeast && d.sendSpace(f.sock) >= d.least {
			f.sock.wakeIO(p, false, true)
			p.socketChanged(f.sock)
		}
		return ret
	}
	if a[1] == levelSocket && a[2] == optionSendTime {
		if a[4] < 16 {
			return -eINVAL
		}
		tv := p.read(a[3], 16)
		sec, usec := int64(le.Uint64(tv)), int32(le.Uint32(tv[8:]))
		if sec < 0 || usec < 0 || usec >= 1000000 {
			return -eDOM
		}
		if sec >= (1<<63-1)/int64(time.Second) {
			p.unimplemented("local datagram send timeout beyond the emulated clock range", a)
			return -eNOSYS
		}
		d.sendTimeout = time.Duration(sec)*time.Second + time.Duration(usec)*time.Microsecond
		return 0
	}
	if a[1] == levelSocket && a[2] == optionSendSize {
		size, errno := p.localBufferSize(a, d.sends)
		if errno != 0 {
			return errno
		}
		d.sends, d.least = size, min(size, d.least)
		return 0
	}
	if a[1] == levelSocket && a[2] == optionReceiveSize {
		size, errno := p.localBufferSize(a, d.takes)
		if errno != 0 {
			return errno
		}
		d.takes = size
		return 0
	}
	p.unimplemented("setsockopt of an option that was not measured", a)
	return -eNOSYS
}

func (d *datagrams) getpeername(p *Process, _ *socket, a []uint64) int64 {
	if d.to == nil {
		return -eNOTCONN
	}
	return p.socketName(a, d.to.proto.(*datagrams).name)
}

func (d *datagrams) ioctl(p *Process, f *socketFD, a []uint64) int64 {
	return d.localIoctl(p, f, uint32(d.bytes), a)
}

// sowriteable and filt_sowrite_common take the smaller of local send
// space and peer receive space. An error bypasses the peer check.
// limit(diverge): With unidentified mbuf layout, local datagram write readiness uses the peer byte budget when the kernel's mbuf accounting may leave less space.
func (d *datagrams) sendSpace(s *socket) int {
	if s.cantSend || d.reset || d.to == nil {
		return d.sendLimit()
	}
	q := d.to.proto.(*datagrams)
	room := q.takes
	if room == 0 && !d.to.cantReceive {
		room = datagramRoom
	}
	return min(d.sendLimit(), q.space(room))
}

func (d *datagrams) ready(s *socket, sending bool) bool {
	if sending {
		return d.sendSpace(s) >= max(1, d.least)
	}
	return s.cantReceive || len(d.messages) > 0 || d.reset
}

func (d *datagrams) wrong() uint32 {
	if d.reset {
		return eCONNRESET
	}
	return 0
}

func (d *datagrams) told(s *socket, filter int16) uint64 {
	return s.told[truth(filter == filterWrite)]
}

func (d *datagrams) filtered(s *socket, filter int16, least int64) (int64, bool, int64, bool) {
	if filter == filterRead {
		if s.cantReceive {
			return 0, true, 0, true
		}
		// filt_soread_common tests sb_cc, including sender addresses, but
		// reports only payload bytes. A pending error is readable without EOF.
		var data int64
		for _, m := range d.messages {
			data += int64(len(m.data))
		}
		room := d.takes
		if room == 0 {
			room = datagramRoom
		}
		if d.reset || int64(d.bytes) >= min(least, int64(room)) {
			return data, false, 0, true
		}
		return data, false, least, true
	}
	return int64(d.sendSpace(s)), s.cantSend, int64(max(1, d.least)), true
}

func (d *datagrams) writeUnreadable(p *Process, f *socketFD, _ []uint64) int64 {
	if f.sock.cantSend {
		return p.brokenPipe(f, false)
	}
	if d.to == nil {
		return -eDESTADDRREQ
	}
	return 0
}

type datagram struct {
	data     []byte
	from     []byte // the sender's address as it was bound, nil of one with no name
	eor      bool   // M_EOR on the final packet buffer
	with     *rights
	stripped bool // address and control consumed before a failed unp_externalize
}

// address is a socket's address as it is said: the one it was bound to, or the 16 bytes of one
// with no name.
func address(name []byte) []byte {
	if name == nil {
		return append([]byte{16, domainLocal}, make([]byte, 14)...)
	}
	return name
}

// datagramPair is socketpair of datagram sockets: two, each sending to the other.
func (p *Process) datagramPair(out uint64) int64 {
	var ends [2]*socket
	for i := range ends {
		p.m.pipes++
		pair := &socketPair{id: p.m.pipes}
		ends[i] = newDatagramSocket(pair)
		ends[i].privileged = p.uid == 0
		nobody := &socket{pair: pair, second: true}
		ends[i].peer, nobody.peer = nobody, ends[i]
	}
	d0, d1 := ends[0].proto.(*datagrams), ends[1].proto.(*datagrams)
	d0.to, d1.to = ends[1], ends[0]
	ends[0].lastPID, ends[1].lastPID = p.pid, p.pid
	d0.from, d1.from = []*socket{ends[1]}, []*socket{ends[0]}
	const readWrite = 2 // O_RDWR
	first := p.newFD(newSocketFD(ends[0], readWrite))
	second := p.newFD(newSocketFD(ends[1], readWrite))
	p.write(out, le32(uint32(first), uint32(second)))
	return 0
}

// datagramAt is the datagram socket bound to a path: ENOENT if nothing is there, ECONNREFUSED
// if the one that was has closed, ENOTSOCK of a regular file, and EPROTOTYPE of a stream socket,
// as measured.
func (p *Process) datagramAt(path string) (*socket, int64) {
	to, errno := p.localSocketAt(path)
	if errno != 0 {
		return nil, errno
	}
	d, ok := to.proto.(*datagrams)
	switch {
	case !ok && to.cantSend && to.cantReceive: // closed: nobody has it, which is said first, by the source
		return nil, -eCONNREFUSED
	case !ok:
		return nil, -ePROTOTYPE
	case d.closed:
		return nil, -eCONNREFUSED
	default:
		return to, 0
	}
}

// disconnect has a datagram socket send to nobody when none is named.
func (s *socket) disconnect() {
	d := s.proto.(*datagrams)
	if d.to == nil {
		return
	}
	others := d.to.proto.(*datagrams)
	for i, other := range others.from {
		if other == s {
			others.from = append(others.from[:i:i], others.from[i+1:]...)
			break
		}
	}
	d.to = nil
}

// datagramConnect is connect of a datagram socket to a path: what it sends to from then on
// when none is named. One connected already is first connected to nobody, by the source, so
// that a path that is not there (ENOENT, as measured) leaves it so.
func (p *Process) datagramConnect(s *socket, path string) int64 {
	to, errno := p.datagramAt(path)
	if errno != 0 {
		return errno
	}
	s.proto.(*datagrams).to = to
	to.proto.(*datagrams).from = append(to.proto.(*datagrams).from, s)
	return 0
}

func (d *datagrams) discardQueue(p *Process) {
	messages := d.messages
	d.messages, d.bytes, d.memory = nil, 0, 0
	for _, m := range messages {
		if m.with != nil {
			m.with.discard(p)
		}
	}
}

// datagramClosed is the last descriptor of a datagram socket closing: what waited in it is
// gone, and those that sent to it when none was named send to nobody now and have that to
// say (ECONNRESET, as measured of the other of a pair).
func (p *Process) datagramClosed(s *socket) {
	d := s.proto.(*datagrams)
	s.disconnect()
	// Nobody who waits on one of those is woken for it, by the source (unp_drop).
	for _, other := range d.from {
		od := other.proto.(*datagrams)
		od.to, od.reset = nil, true
	}
	d.from, d.closed = nil, true
	d.discardQueue(p)
}

func (*datagrams) trySend(p *Process, op *pipeOp) (int64, bool) {
	return p.tryDatagramSend(op)
}

// A change elsewhere on the pair is not a write wakeup. In particular,
// increasing SO_SNDBUF alone does not wake an existing sbwait.
func (p *Process) tryDatagramSend(op *pipeOp) (int64, bool) {
	s := op.f.(*socketFD).sock
	if s.gone {
		return -eBADF, true
	}
	if op.had == int(s.told[1]) {
		return 0, false
	}
	n, ok := p.sendDatagramRecord(op, false)
	if !ok {
		op.timed.deadline = p.datagramSendDeadline(s)
	}
	return n, ok
}

// sosendcheck rejects each part above the high-water mark, but waits
// for space if only their sum exceeds it. MSG_DONTWAIT alone still
// waits here. sendit_x passes the already gathered list to sosend_list.
func (p *Process) sendDatagramRecord(op *pipeOp, batch bool) (int64, bool) {
	f := op.f.(*socketFD)
	s := f.sock
	u := s.udpProto()
	d, _ := s.proto.(*datagrams)
	var limit uint64
	var connected bool
	if u != nil {
		limit, connected = uint64(u.sends), u.connected
	} else {
		limit, connected = uint64(d.sendLimit()), d.to != nil
	}
	switch {
	case op.flags&messageOOB != 0:
		return -eOPNOTSUPP, true
	case op.room > 1<<31-1:
		return -eINVAL, true
	case s.cantSend:
		if !f.noSigpipe && op.flags&messageNoSignal == 0 {
			to := p.current
			if op.timed != nil {
				to = op.timed
			}
			p.sendSignal(pendingSignal{sig: sigPipe, status: sigPipe, pid: p.pid, uid: p.uid, to: to})
		}
		return -ePIPE, true
	case u != nil && u.failed != 0:
		errno := u.failed
		u.failed = 0
		p.socketChanged(s)
		return -errno, true
	case d != nil && d.reset:
		d.reset = false
		return -eCONNRESET, true
	case len(op.from) == 0 && !connected:
		return -eDESTADDRREQ, true
	case op.room > limit || !batch && uint64(len(op.beside)) > limit:
		return -eMSGSIZE, true
	case !batch && op.room+uint64(len(op.beside)) > limit:
		if f.flags&flagNonblock != 0 || op.flags&messageNBIO != 0 {
			return -eAGAIN, true
		}
		op.had = int(s.told[1])
		return 0, false
	}
	data := op.data
	for _, part := range op.into {
		if len(data) == 0 {
			data = p.read(part.addr, part.size)
		} else {
			data = append(data, p.read(part.addr, part.size)...)
		}
	}
	if u != nil {
		return p.udpTransmit(f, data, op.flags, op.from, op.beside), true
	}
	with, errno := p.internalizeRights(op.beside, nil)
	if errno != 0 {
		return errno, true
	}
	n := d.enqueue(p, data, op.flags, op.from, with)
	if n < 0 && with != nil {
		with.discard(p)
	}
	return n, true
}

func (d *datagrams) enqueue(p *Process, data []byte, flags uint64, name []byte, with *rights) int64 {
	to := d.to
	if len(name) != 0 {
		if to != nil {
			return -eISCONN
		}
		path, _, errno := localPathBytes(name)
		if errno != 0 {
			return errno
		}
		if to, errno = p.datagramAt(path); errno != 0 {
			return errno
		}
	}
	if to.cantReceive { // sorflush sets SB_DROP; sbappendaddr then fails with EINVAL
		return -eINVAL
	}
	// sbappendaddr queues the sender's address even for a zero-byte write
	// (localdgzero.c). That record takes space and wakes readers.
	q := to.proto.(*datagrams)
	msg := datagram{data: data, from: d.name, eor: flags&messageEOR != 0, with: with}
	need := msg.bytes()
	room := q.takes
	if room == 0 {
		room = datagramRoom
	}
	q.accountQueue(p.m)
	// sbappendaddr requires the whole sender address to fit in MLEN.
	if q.layout.known() && len(d.name) > q.layout.mlen {
		return -eNOBUFS
	}
	if len(d.name) > mcacheMLen && !q.layout.known() {
		p.unimplemented("a local datagram source address over 224 bytes with unknown mbuf layout", nil)
		return -eNOSYS
	}
	if q.space(room) < need {
		return -eNOBUFS
	}
	if !q.layout.known() {
		least, most := 0, 0
		for _, m := range q.messages {
			buffers := 1
			if !m.stripped {
				buffers++
			}
			if m.with != nil {
				buffers++
				most += clusterSize
			}
			least += buffers * bufferLeast
			most += buffers * bufferMost
			if len(m.data) > clusterSize {
				// Bound both a chain of ordinary clusters and big clusters.
				most += ((len(m.data) + 4095) / 4096) * (4096 + 2*bufferMost)
			} else if len(m.data) > 0 {
				most += clusterSize
			}
		}
		if 8*room-least < need {
			return -eNOBUFS
		}
		if 8*room-most < need {
			p.unimplemented("a local datagram queue needing the kernel's mbuf layout", []uint64{uint64(room), uint64(len(q.messages))})
			return -eNOSYS
		}
	}
	q.memory += q.charge(msg)
	q.messages = append(q.messages, msg)
	q.bytes += need
	// uipc_send wakes the receiver after sbappendaddr succeeds. A
	// datagram connect alone leaves no work for the launchd job.
	p.m.socketAsked(p, to)
	to.wakeIO(p, true, false)
	p.socketChanged(to)
	return int64(len(data))
}

// datagramReceive receives one message: as much of it as there is room for, the rest lost, as
// measured. With none there it waits, or for one that does not wait is EAGAIN.
func (p *Process) datagramReceive(f *socketFD, op *pipeOp) int64 {
	for _, s := range op.into {
		op.room += s.size
	}
	if op.flags&messageOOB != 0 { // uipc_usrreq.c has no pru_rcvoob
		return -eOPNOTSUPP
	}
	// MSG_WAITALL and MSG_WAITSTREAM do not cross atomic records.
	// recvmsg reports the caller's flag bits as well as the marks below.
	if r, ok := p.tryDatagram(op); ok {
		return r
	}
	if f.flags&flagNonblock != 0 || op.flags&(messageDontWait|messageNBIO) != 0 {
		return -eAGAIN
	}
	// unp_disconnect clears the peer without shutting down reception.
	// After ECONNRESET is consumed, soreceive can wait for another
	// sender or be interrupted as usual (localdgreset.c).
	p.current.pipeOp = op
	p.wait(waitPipe, f.sock.pair.id, time.Time{}, result{})
	return 0
}

// tryDatagram gives the first message that waits, if one does, or what went wrong.
func (p *Process) tryDatagram(op *pipeOp) (int64, bool) {
	s := op.f.(*socketFD).sock
	d := s.proto.(*datagrams)
	if len(d.messages) == 0 {
		if d.reset {
			if op.flags&messagePeek == 0 { // a look leaves it to be said again
				d.reset = false
			}
			return -eCONNRESET, true
		}
		// soreceive checks pending errors first, then returns without
		// waiting when no bytes were requested and no record is queued.
		if s.cantReceive || op.room == 0 {
			if op.address != 0 && op.length != 0 && op.message == 0 {
				p.write(op.length, le32(0))
			}
			return p.received(op), true
		}
		return 0, false
	}
	m := d.messages[0]
	// soreceive_addr and soreceive_ctl detach the leading mbufs before
	// externalizing descriptors or copying payload bytes. Either can fail
	// while leaving just the payload queued (dgrights.c).
	if op.flags&messagePeek == 0 && !m.stripped {
		rest := datagram{data: m.data, eor: m.eor, stripped: true}
		d.messages[0] = rest
		d.bytes -= m.bytes() - rest.bytes()
		d.memory -= d.charge(m) - d.charge(rest)
	}
	if m.with != nil {
		if err := p.takeRights(op, m.with); err != 0 {
			p.socketChanged(s)
			return err, true
		}
	}
	n := min(uint64(len(m.data)), op.room)
	p.put(op, m.data[:n])
	op.done = int64(n)
	// With no room, soreceive skips the entire copy loop. The packet
	// buffer remains and signals MSG_TRUNC even for an empty datagram.
	if op.room == 0 || n < uint64(len(m.data)) {
		op.marks |= messageShort
	} else if m.eor {
		op.marks |= messageEOR
	}
	op.from, op.named = m.from, !m.stripped
	// recvfrom: whom it is from, as much as there is room for, and how long all of it is, as
	// measured; with nowhere to say how long, nothing.
	if op.address != 0 && op.length != 0 && op.message == 0 {
		var from []byte
		if !m.stripped {
			from = address(m.from)
			p.write(op.address, from[:min(len(from), int(p.u32(op.length)))])
		}
		p.write(op.length, le32(uint32(len(from))))
	}
	if op.flags&messagePeek == 0 {
		d.bytes -= d.messages[0].bytes()
		d.memory -= d.charge(d.messages[0])
		d.messages[0] = datagram{}
		d.messages = d.messages[1:]
		// uipc_rcvd wakes the connected peer, not necessarily the
		// sender of this datagram. A peek leaves the record intact.
		if d.to != nil {
			d.to.notifyIO(p)
		}
		p.socketChanged(s)
	}
	return p.received(op), true
}
