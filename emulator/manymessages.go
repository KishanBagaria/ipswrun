package emulator

import "time"

// Several messages in one call (sendmsg_x, recvmsg_x) and the end of a connection whose socket
// stays (disconnectx). As measured on macOS 27.2.1 (tests/kernel/sockets/manymsgs.c) and as the
// kernel's source has them (sendmsg_x, sendit_x, recvmsg_x and disconnectx in
// bsd/kern/uipc_syscalls.c, soreceive_m_list in uipc_socket.c, udp_disconnectx in
// bsd/netinet/udp_usrreq.c). Each message is a struct msghdr_x: a struct msghdr and after it
// how long what it holds is, which a receive says and a send leaves alone.

const (
	manyHeader   = 56      // a struct msghdr_x
	manyMost     = 1024    // UIO_MAXIOV: receive count and iovec limit
	manyAtOnce   = 256     // kern.ipc.maxrecvmsgx: more than this are not received in one call
	messageNBIO  = 0x20000 // MSG_NBIO: not to wait, as the kernel asks of itself
	associateAny = 0       // SAE_ASSOCID_ANY
	associateAll = 0xffffffff
)

// messageList holds one detached record. Its first instance also carries
// the output array across a wait. present distinguishes an empty record from EOF.
type messageList struct {
	at         uint64
	count      uint64
	data, from []byte
	present    bool
}

// Another local control record starts a new message even on a stream.
func recordWaits(s *socket) bool {
	if l := s.local(); l != nil {
		return len(l.rights) > 0 || len(s.data) > 0
	}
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

// internalize_user_msg_x and recvmsg_x copy the entire extended header,
// then validate the vectors and their aggregate signed length.
func (p *Process) batchHeader(at uint64) (messageHeader, []stretch, uint64, int64) {
	h := p.messageHeader(at)
	p.u64(at + 48)
	if h.count == 0 || h.count > manyMost {
		return h, nil, 0, -eMSGSIZE
	}
	parts := p.stretches(h)
	var size uint64
	for _, part := range parts {
		if part.size > 1<<63-1-size {
			return h, nil, 0, -eINVAL
		}
		size += part.size
	}
	return h, parts, size, 0
}

// A connected datagram batch wakes readers only after all its messages
// have arrived. Likewise a reader takes its whole batch before waking peers.
func (m *Machine) holdSocketChanges() func() {
	if m.held != nil {
		return func() {}
	}
	var held []uint64
	m.held = &held
	return func() {
		m.held = nil
		for _, id := range held {
			m.streamChanged(id)
		}
	}
}

// XNU sendit_x gathers connected datagrams before sending any, ignoring
// their destination fields. A bad iovec count aborts the whole list but
// reports the prefix count; a datagram over the high-water mark instead
// ends the list and sends the prefix (manymsgs.c, msgbatch.c).
func sysSendmsgX(p *Process, a []uint64) int64 {
	count, flags := uint64(uint32(a[2])), uint64(uint32(a[3]))
	if flags&messageSkipFilter != 0 {
		return -ePERM
	}
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	batch := sendsAtOnce(f.sock)
	if batch {
		var limit uint64
		if u := f.sock.udpProto(); u != nil {
			limit = uint64(u.sends)
		} else {
			limit = uint64(f.sock.proto.(*datagrams).sendLimit())
		}
		for i := uint64(0); i < count; i++ {
			h, parts, size, err := p.batchHeader(a[1] + manyHeader*i)
			if err == -eMSGSIZE && i != 0 {
				return int64(i)
			}
			if err != 0 {
				return err
			}
			if size > limit {
				if i == 0 {
					return -eMSGSIZE
				}
				count = i
				break
			}
			for _, part := range parts {
				p.read(part.addr, part.size)
			}
			if h.beside != 0 && h.room != 0 {
				// sockargs expands 32-bit descriptors to pointers in one 2 KiB cluster.
				if h.room < besideHeader || besideHeader+2*(uint64(h.room)-besideHeader) > 2048 {
					return -eINVAL
				}
				p.read(h.beside, uint64(h.room))
			}
		}
		if flags&^(messageDontWait|messageNBIO) != 0 {
			return -eINVAL
		}
		defer p.m.holdSocketChanges()()
	}
	waits := f.flags&flagNonblock == 0 && flags&(messageDontWait|messageNBIO) == 0
	how := flags&^messageNBIO | messageDontWait
	if f.sock.udpProto() != nil {
		how &^= messageDontWait
	}
	for i := uint64(0); i < count; i++ {
		at := a[1] + manyHeader*i
		h, _, size, r := p.batchHeader(at)
		if r == 0 {
			if batch {
				h.name, h.nameSize = 0, 0
				if h.room == 0 {
					h.beside = 0
				}
			}
			if d, ok := f.sock.proto.(*datagrams); ok {
				// sendit_x checks only the payload against sb_hiwat before
				// appending the controls and handing the list to sosend_list.
				r = d.sendMessage(p, f, h, flags, true)
			} else {
				r = f.sock.proto.sendmsg(p, f, h, []uint64{a[0], at, how})
			}
			if waits && (r == -eAGAIN || r >= 0 && uint64(r) < size || p.current.state == waiting) {
				p.unimplemented("sendmsg_x that has to wait", a)
				return -eNOSYS
			}
		}
		if r < 0 {
			if i != 0 && (r == -eAGAIN || r == -eMSGSIZE || r == -eNOBUFS || r == -eINTR) {
				return int64(i)
			}
			return r
		}
	}
	return int64(count)
}

// soreceive_m_list removes complete records before even looking at the
// caller's headers. A stream without control boundaries forms one record,
// even when more than fits in the first iovec was queued.
func sysRecvmsgX(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	count, flags := uint64(uint32(a[2])), uint64(uint32(a[3]))
	if count == 0 || count > manyMost || flags&^(messageDontWait|messageNBIO) != 0 {
		return -eINVAL
	}
	switch f.sock.proto.(type) {
	case *datagrams, *udp, *localStream, *tcp:
	default:
		p.unimplemented("recvmsg_x outside local sockets, UDP and TCP", a)
		return -eNOSYS
	}
	if flags != 0 {
		flags = messageDontWait
	}
	defer p.m.holdSocketChanges()()
	list := &messageList{at: a[1], count: min(count, manyAtOnce)}
	op := &pipeOp{f: f, flags: flags, list: list, room: 1<<63 - 1}
	r := p.socketReceiveInto(f, op)
	if p.current.state == waiting && p.current.pipeOp == op {
		return 0
	}
	return p.receivedList(op, r)
}

// receivedList also runs when the first record arrives after a wait.
// No subsequent record waits. XNU keeps ancillary records in a separate
// list, advancing one entry for each packet while any remain.
func (p *Process) receivedList(op *pipeOp, r int64) (got int64) {
	if r < 0 || !op.list.present {
		return r
	}
	f, list := op.f.(*socketFD), op.list
	var records []*messageList
	var controls [][]byte
	for {
		if op.named {
			op.list.from = address(op.from)
		}
		records = append(records, op.list)
		if len(op.beside) > 0 {
			controls = append(controls, op.beside)
		}
		if uint64(len(records)) >= list.count || !recordWaits(f.sock) {
			break
		}
		op = &pipeOp{f: f, flags: messageDontWait, list: &messageList{}, room: 1<<63 - 1}
		r = p.socketReceiveInto(f, op)
		if r < 0 {
			return r
		}
		if !op.list.present {
			break
		}
	}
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
	for i, record := range records {
		at := list.at + manyHeader*uint64(i)
		h, parts, size, err := p.batchHeader(at)
		if err != 0 {
			return err
		}
		// The output buffers can overlap the header. XNU copies back the
		// original header with only the result fields changed.
		header := p.read(at, manyHeader)
		n := min(size, uint64(len(record.data)))
		p.put(&pipeOp{into: parts}, record.data[:n])
		if h.name != 0 && h.nameSize != 0 {
			p.write(h.name, record.from[:min(int(h.nameSize), len(record.from))])
			le.PutUint32(header[8:], uint32(len(record.from)))
		}
		var marks uint32
		if h.beside != 0 && h.room != 0 {
			var control []byte
			if i < len(controls) {
				control = controls[i]
			}
			fits := min(int(h.room), len(control))
			p.write(h.beside, control[:fits])
			le.PutUint32(header[40:], uint32(fits))
			if fits < len(control) {
				marks = messageCut
			}
		}
		le.PutUint32(header[44:], marks)
		le.PutUint64(header[48:], n)
		p.write(at, header)
	}
	return int64(len(records))
}

// XNU sodisconnectxlocked leaves both validation and the connection state
// to the protocol. Only UDP and TCP of the protocols here implement it.
// Both ignore the connection ID (disconn.c).
func sysDisconnectx(p *Process, a []uint64) int64 {
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	s := f.sock
	u, t := s.udpProto(), s.tcpProto()
	if u == nil && t == nil {
		return -eOPNOTSUPP
	}
	if aid := uint32(a[1]); aid != associateAny && aid != associateAll {
		return -eINVAL
	}
	if u != nil {
		if !u.connected {
			return -eNOTCONN
		}
		if u.host != nil {
			p.udpStops(s, "disconnectx beyond the machine", a)
			return -eNOSYS
		}
		u.disconnect()
		return 0
	}
	if t.host != nil || t.state == tcpConnecting {
		p.unimplemented("disconnectx of an outbound TCP socket", a)
		return -eNOSYS
	}
	// tcp_disconnect closes an embryonic connection immediately. A
	// listener keeps its accept queue until close, but takes no new calls.
	switch t.state {
	case tcpRefused, tcpDropped:
		return -eINVAL
	case tcpFresh, tcpListening:
		if t.port == 0 {
			t.any = true
		}
		p.m.tcpLetGo(s, time.Time{})
		p.tcpReset(s, 0)
		return 0
	}
	// Unlike close, the descriptor and its unread bytes remain available
	// after the reset. With nothing unread, drain queued writes before FIN.
	if len(s.data) != 0 || t.linger[0] != 0 && t.linger[1] == 0 {
		p.tcpReset(s, 0)
		if s.peer.tcpProto().state == tcpConnected {
			p.tcpReset(s.peer, eCONNRESET)
		}
		return 0
	}
	s.cantReceive, t.deaf = true, true
	s.tell(true, false)
	if !s.cantSend {
		p.tcpEnds(s)
	} else {
		p.tcpChanged(s)
	}
	return 0
}
