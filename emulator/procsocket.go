package emulator

import "fmt"

// Like the pipe handles in pidFDInfo, these stand for XNU's opaque
// VM_KERNEL_ADDRHASH values. The peer names exactly the same two objects.
func socketHandles(out []byte, s *socket) {
	id := s.pair.id<<2 | uint64(truth(s.second))<<1
	le.PutUint64(out, id)
	le.PutUint64(out[8:], id|1)
}

// fill_sockbuf_info for a local socket buffer. XNU sbreserve sets
// sb_mbmax to eight times the high water mark (uipc_socket2.c).
func localBufferInfo(out []byte, high, low int, flags uint16, resized bool) {
	if resized {
		flags |= 0x200 // SB_USRSIZE
	}
	le.PutUint32(out[4:], uint32(high))
	le.PutUint32(out[12:], uint32(high*8))
	le.PutUint32(out[16:], uint32(low))
	le.PutUint16(out[20:], flags|0x100) // SB_UNIX
}

func (b *localBase) receiveBufferInfo(out []byte, high, low int) {
	if b.flushed {
		localBufferInfo(out, b.takes, low, 0x84, b.wasResized || b.takes != 0) // SB_DROP
	} else {
		localBufferInfo(out, high, low, 4, b.takes != 0)
	}
}

// XNU pid_socketinfo zeroes socket_fdinfo (including soi_stat) before
// fill_socketinfo fills the common and protocol-specific fields. See
// tests/kernel/proc/procsocket.c for the AF_UNIX layout and state bits.
func (p *Process) procSocketInfo(file fd, header []byte, buf uint64, a []uint64) int64 {
	f, ok := file.(*socketFD)
	if !ok {
		p.unimplemented("proc_info socket information for a host descriptor", a)
		return -eNOSYS
	}
	s := f.sock
	var out [792]byte
	copy(out[:], header)
	var base *localBase
	var peer *socket
	var options, state uint16
	switch l := s.proto.(type) {
	case *udp:
		return p.procUDPInfo(f, l, out[:], buf, a)
	case *localStream:
		base = &l.localBase
		var sent, debit int
		if !l.lone {
			peer = s.peer
			if peer == nil || peer.local() == nil {
				p.unimplemented("proc_info local stream with a non-local peer", a)
				return -eNOSYS
			}
			var known bool
			sent, debit, known = peer.local().bufferUsage(p.m, peer)
			if !known || l.sendMBUnknown {
				p.unimplemented("proc_info local stream with unknown send buffer charges", a)
				return -eNOSYS
			}
			if peer.gone {
				state |= 0x2000 // SS_ISDISCONNECTED
				peer = nil
			}
		}
		if l.listening {
			options |= 2 // SO_ACCEPTCONN
			le.PutUint16(out[194:], uint16(len(l.pending)))
			le.PutUint16(out[198:], uint16(l.backlog))
		}
		le.PutUint32(out[176:], socketStream)
		l.receiveBufferInfo(out[208:], l.size(l.takes), l.receiveLeast())
		if !l.flushed {
			count, memory, known := l.bufferUsage(p.m, s)
			if !known {
				p.unimplemented("proc_info local stream with unknown receive mbuf layout", a)
				return -eNOSYS
			}
			le.PutUint32(out[208:], uint32(count))
			le.PutUint32(out[216:], uint32(memory))
		}
		// uipc_send and unp_rcvd debit and credit both water marks.
		high := l.size(l.sends)
		localBufferInfo(out[232:], high-sent, l.sendLeast(), 0, l.sends != 0)
		le.PutUint32(out[244:], uint32(8*high+l.sendMBDelta-debit))
	case *datagrams:
		base, peer = &l.localBase, l.to
		if len(l.messages) != 0 && l.payload <= 0 {
			p.unimplemented("proc_info local datagram with unknown mbuf layout", a)
			return -eNOSYS
		}
		if l.reset {
			le.PutUint16(out[202:], eCONNRESET)
		}
		room := l.takes
		if room == 0 {
			room = datagramRoom
		}
		le.PutUint32(out[176:], socketDatagram)
		l.receiveBufferInfo(out[208:], room, int(truth(!l.flushed)))
		le.PutUint32(out[208:], uint32(l.bytes))
		le.PutUint32(out[216:], uint32(l.memory))
		localBufferInfo(out[232:], datagramMost, max(l.least, 1), 0, false)
	default:
		p.unimplemented(fmt.Sprintf("proc_info socket information for %T", s.proto), a)
		return -eNOSYS
	}
	socketHandles(out[160:], s)
	le.PutUint32(out[184:], domainLocal)
	le.PutUint32(out[256:], 3) // SOCKINFO_UN
	copy(out[280:535], base.name)
	if peer != nil {
		state |= 2 // SS_ISCONNECTED
		socketHandles(out[264:], peer)
		switch other := peer.proto.(type) {
		case *localStream:
			copy(out[535:790], other.name)
		case *datagrams:
			copy(out[535:790], other.name)
		}
	}
	if base.reuse {
		options |= optionReuse
	}
	if base.reusePort {
		options |= optionShare
	}
	if f.flags&flagNonblock != 0 {
		state |= 0x100 // SS_NBIO
	}
	if s.cantReceive {
		state |= 0x20 // SS_CANTRCVMORE
	}
	if s.cantSend {
		state |= 0x10 // SS_CANTSENDMORE
	}
	le.PutUint16(out[188:], options)
	le.PutUint16(out[192:], state)
	return p.writeSocketInfo(s, out[:], buf, a)
}

// Socket filters are attached to the socket, including disabled filters
// on duplicate descriptors. XNU poll installs temporary EV_ONESHOT notes
// (sys_generic.c), whereas soo_select sets SB_SEL until a wakeup.
func (p *Process) socketNotes(s *socket) (notes [2]bool, known bool) {
	matches := func(id uint64) bool {
		f, ok := p.fds[id].(*socketFD)
		return ok && f.sock == s
	}
	mark := func(id uint64, filter int16) {
		switch filter {
		case filterRead, filterExcept, filterWrite:
			if matches(id) {
				notes[truth(filter == filterWrite)] = true
			}
		}
	}
	hasSocket := false
	for _, file := range p.fds {
		switch f := file.(type) {
		case *socketFD:
			if f.sock == s {
				hasSocket = true
			}
		case *userKqueue:
			for _, n := range f.notes {
				if !n.vanished {
					mark(n.event.ident, n.event.filter)
				}
			}
		}
	}
	if !hasSocket {
		return notes, true
	}
	for _, q := range p.kqueues {
		for key := range q.pipes {
			mark(key.ident, key.filter)
		}
	}
	for _, t := range p.threads {
		w := t.polling
		if t.state != waiting || w == nil {
			continue
		}
		if !p.readableAll(w.fds, w.count*8) {
			return notes, false
		}
		// limit(divergence): Like pollAll, read pending poll requests from guest memory instead of retaining a private copy.
		fds := p.read(w.fds, w.count*8)
		for i := uint64(0); i < w.count; i++ {
			if matches(uint64(le.Uint32(fds[i*8:]))) {
				events := le.Uint16(fds[i*8+4:])
				if events&(pollReading|pollHangup) != 0 {
					notes[0] = true
				}
				if events&pollWriting != 0 {
					notes[1] = true
				}
			}
		}
	}
	return notes, true
}

func (p *Process) writeSocketInfo(s *socket, out []byte, buf uint64, a []uint64) int64 {
	// socreate sets SS_PRIV for a superuser. Accepted sockets inherit
	// their listener's state in sonewconn (source only for root).
	if s.privileged {
		out[192] |= 0x80
	}
	for i, selected := range s.selecting {
		if selected {
			out[228+24*i] |= 8
		}
	}
	for _, owner := range p.m.procs {
		notes, known := owner.socketNotes(s)
		if !known {
			p.unimplemented("proc_info socket with unreadable poll registrations", a)
			return -eNOSYS
		}
		for i, attached := range notes {
			if attached {
				out[228+24*i] |= 0x40
			}
		}
	}
	if !p.writes(buf, out) {
		return -eFAULT
	}
	return int64(len(out))
}
