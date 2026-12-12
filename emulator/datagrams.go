package emulator

import "time"

// Datagram sockets of the local domain: each send is one message, received whole or cut short,
// to the other of a pair, to the socket it was connected to, or to the one bound to a path it
// names. As the kernel's source has them (uipc_send, unp_connect, unp_disconnect and unp_drop
// in bsd/kern/uipc_usrreq.c; sosend, soreceive and soconnectlock in uipc_socket.c; sbappendaddr
// in uipc_socket2.c) and as measured on macOS 27.2.1 (tests/kernel/sockets/localdgram.c).
//
// How many messages a socket holds is the one thing here not known for every release. A
// message is taken while there is room for its bytes and its sender's address both in the
// bytes a socket holds (4096) and in the memory the kernel keeps them in (32768), where each
// message takes a buffer for the address and one for the bytes, with a larger one when the
// bytes are many. On macOS 27.2.1 that was measured to fit a buffer of 512 bytes with room for
// 288 in it; the source has 256 for kernels built another way, and which a release is cannot
// be read from it. So the bytes always decide, and the memory decides only where the least a
// message can take and the most agree; where they do not, the run stops and says so.

const (
	datagramMost        = 2048   // the most bytes in one message (SO_SNDBUF)
	datagramRoom        = 4096   // the bytes a socket holds, addresses counted (SO_RCVBUF)
	datagramMemory      = 32768  // the memory they may take: eight times that
	bufferLeast         = 256    // what a buffer takes at least, of the two sizes the source has
	bufferMost          = 512    // and at most
	clusterSize         = 2048   // the larger buffer for many bytes
	messageShort        = 0x10   // MSG_TRUNC: the message was longer than the room for it
	datagramOOB         = 1      // MSG_OOB
	datagramDontRoute   = 4      // MSG_DONTROUTE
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
	messages []datagram
	bytes    int
	to       *socket
	from     []*socket
	reset    bool
	closed   bool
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
	// source, but for an address that cannot be read at all.
	switch {
	case a[2] > mostOfAddress:
		return -eNAMETOOLONG
	case a[1] == 0:
		return -eINVAL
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
	n := p.datagramSend(f, data, flags, 0, 0)
	if written && n > 0 { // FWASWRITTEN in XNU sys_generic.c, unlike send(2)
		f.flags |= flagWritten
	}
	return n
}

func (d *datagrams) sendto(p *Process, f *socketFD, a []uint64) int64 {
	f.sock.lastPID = p.pid
	if a[2] > datagramMost { // too long to be sent: what it holds is not read
		return p.datagramSend(f, make([]byte, datagramMost+1), a[3], a[4], a[5])
	}
	return p.datagramSend(f, p.read(a[1], a[2]), a[3], a[4], a[5])
}

func (d *datagrams) sendmsg(p *Process, f *socketFD, h messageHeader, a []uint64) int64 {
	f.sock.lastPID = p.pid
	if h.beside != 0 {
		p.unimplemented("something beside the bytes of a message sent over a datagram socket", a)
		return -eNOSYS
	}
	return p.datagramSend(f, p.readMessage(h), a[2], h.name, uint64(h.nameSize))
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
		d.messages, d.bytes, d.takes = nil, 0, 0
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
		s.cantSend = true
		s.tell(false, true)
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
		value = datagramMost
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
	// sosetopt accepts at least four bytes and caps SO_SNDLOWAT at
	// this socket's own high-water mark (localdgopts.c).
	if a[1] == levelSocket && a[2] == optionSendLeast && a[4] > 4 {
		a[4] = 4
	}
	if ret, ok := d.setsockoptCommon(p, f, a, datagramMost); ok {
		if ret == 0 && a[2] == optionSendLeast && d.sendSpace(f.sock) >= d.least {
			f.sock.tell(false, true)
			p.socketChanged(f.sock)
		}
		return ret
	}
	if a[1] == levelSocket && a[2] == optionReceiveSize {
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
		d.takes = int(min(size, 8<<20))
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
// limit(diverge): Local datagram write readiness uses the peer byte budget when the kernel's mbuf accounting may leave less space.
func (d *datagrams) sendSpace(s *socket) int {
	if s.cantSend || d.reset || d.to == nil {
		return datagramMost
	}
	q := d.to.proto.(*datagrams)
	room := q.takes
	if room == 0 && !d.to.cantReceive {
		room = datagramRoom
	}
	return max(0, min(datagramMost, room-q.bytes))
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
	data []byte
	from []byte // the sender's address as it was bound, nil of one with no name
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
	d.from, d.messages, d.bytes, d.closed = nil, nil, 0, true
}

// datagramSend sends one message: to the address named, or to the socket connected to. As
// measured: with nobody to send to it is EDESTADDRREQ, more than 2048 bytes EMSGSIZE, an
// address named by one that is connected EISCONN, and a socket with no room ENOBUFS, at once
// and without waiting. From the source: what went wrong before is said first, and once.
func (p *Process) datagramSend(f *socketFD, data []byte, flags, addr, size uint64) int64 {
	s := f.sock
	d := s.proto.(*datagrams)
	// sosend rejects MSG_OOB on datagrams. MSG_DONTROUTE has no
	// routing table to bypass in the local domain.
	if flags&datagramOOB != 0 {
		return -eOPNOTSUPP
	}
	if flags&^(messageDontWait|messageNoSignal|datagramDontRoute) != 0 {
		p.unimplemented("a send to a datagram socket asked for in a way that was not measured", []uint64{flags})
		return -eNOSYS
	}
	if addr != 0 && size > mostOfAddress {
		return -eNAMETOOLONG
	}
	if len(d.name) > bufferLeast-32 {
		// An address this long has no room in the smaller of the buffers the source has, where
		// every send from it would be refused, and has in the larger.
		p.unimplemented("a datagram sent from a socket bound to an address of more than 224 bytes", nil)
		return -eNOSYS
	}
	switch {
	case s.cantSend:
		return p.brokenPipe(f, flags&messageNoSignal != 0)
	case d.reset:
		d.reset = false
		return -eCONNRESET
	case addr == 0 && d.to == nil:
		return -eDESTADDRREQ
	case len(data) > datagramMost:
		return -eMSGSIZE
	case addr != 0 && d.to != nil:
		return -eISCONN
	}
	to := d.to
	if addr != 0 { // the address is judged last, by the source
		path, _, errno := p.localPath(addr, size, false)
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
	need := len(data) + len(address(d.name))
	least, most := 0, 0
	for _, m := range q.messages {
		least += 2 * bufferLeast
		if most += 2 * bufferMost; len(m.data) > 0 {
			most += clusterSize
		}
	}
	// What it holds is what it was told to (SO_RCVBUF), and the memory eight times that, as
	// measured of 4096 to 1 MB; of more, where the source has the memory stop growing, the
	// memory was not measured.
	room := datagramRoom
	if q.takes != 0 {
		room = q.takes
	}
	memory := 8 * room
	switch {
	case room-q.bytes < need:
		return -eNOBUFS
	case room > 1<<20 && memory-most < need:
		p.unimplemented("a datagram socket told to hold more than 1 MB with this many messages waiting, where the memory they may take was not measured", []uint64{uint64(room), uint64(len(q.messages))})
		return -eNOSYS
	case memory-least < need:
		return -eNOBUFS
	case memory-most < need:
		p.unimplemented("a datagram socket with this many messages waiting: whether it has room for more is the kernel's own arithmetic of its buffers, which differs between releases", []uint64{uint64(len(q.messages)), uint64(len(data))})
		return -eNOSYS
	}
	q.messages = append(q.messages, datagram{data: data, from: d.name})
	q.bytes += need
	to.tell(true, false)
	p.socketChanged(to)
	return int64(len(data))
}

// datagramReceive receives one message: as much of it as there is room for, the rest lost, as
// measured. With none there it waits, or for one that does not wait is EAGAIN.
func (p *Process) datagramReceive(f *socketFD, op *pipeOp) int64 {
	for _, s := range op.into {
		op.room += s.size
	}
	if op.flags&datagramOOB != 0 { // uipc_usrreq.c has no pru_rcvoob
		return -eOPNOTSUPP
	}
	// soreceive waits for the remaining bytes of MSG_WAITALL only on
	// non-atomic protocols. A local datagram still ends at one record.
	if op.flags&^(messagePeek|messageDontWait|messageWaitAll) != 0 {
		p.unimplemented("a receive from a datagram socket asked for in a way that was not measured", []uint64{op.flags})
		return -eNOSYS
	}
	if r, ok := p.tryDatagram(op); ok {
		return r
	}
	if f.flags&flagNonblock != 0 || op.flags&messageDontWait != 0 {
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
	n := min(uint64(len(m.data)), op.room)
	p.put(op, m.data[:n])
	op.done = int64(n)
	// With no room, soreceive skips the entire copy loop. The packet
	// buffer remains and signals MSG_TRUNC even for an empty datagram.
	if op.room == 0 || n < uint64(len(m.data)) {
		op.marks |= messageShort
	}
	op.from, op.named = m.from, true
	// recvfrom: whom it is from, as much as there is room for, and how long all of it is, as
	// measured; with nowhere to say how long, nothing.
	if op.address != 0 && op.length != 0 && op.message == 0 {
		from := address(m.from)
		p.write(op.address, from[:min(len(from), int(p.u32(op.length)))])
		p.write(op.length, le32(uint32(len(from))))
	}
	if op.flags&messagePeek == 0 {
		d.messages = d.messages[1:]
		d.bytes -= len(m.data) + len(address(m.from))
		p.socketChanged(s)
	}
	return p.received(op), true
}
