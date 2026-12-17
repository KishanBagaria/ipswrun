package emulator

// connectx_nocancel copies the endpoint pair and iovec descriptors before
// connectitx. Only errors after that point copy out the count and ID (tcpx.c).
func sysConnectx(p *Process, a []uint64) int64 {
	f, err := p.socketOf(a[0])
	if err != 0 {
		return err
	}
	if a[1] == 0 {
		return -eINVAL
	}
	if !p.readableAll(a[1], 40) {
		return -eFAULT
	}
	ep := p.read(a[1], 40)
	src, dst := le.Uint64(ep[8:]), le.Uint64(ep[24:])
	slen, dlen := le.Uint32(ep[16:]), le.Uint32(ep[32:])
	if err := streamDestination(p, src, slen); err != 0 {
		return err
	}
	if dst == 0 {
		return -eINVAL
	}
	if err := streamDestination(p, dst, dlen); err != 0 {
		return err
	}
	var parts []stretch
	var size uint64
	if a[4] != 0 {
		count := uint32(a[5])
		if count == 0 || count > manyMost || a[6] == 0 {
			return -eINVAL
		}
		if !p.readableAll(a[4], 16*uint64(count)) {
			return -eFAULT
		}
		parts = p.stretches(messageHeader{parts: a[4], count: count})
		for _, v := range parts {
			if v.size > 1<<63-1-size {
				return -eINVAL
			}
			size += v.size
		}
	}
	to := []uint64{a[0], dst, uint64(dlen)}
	from := []uint64{a[0], src, uint64(slen)}
	n, cid, err := p.connectInitial(f, from, to, le.Uint32(ep), uint32(a[3]), parts, size)
	if err == -eNOSYS {
		return err
	}
	if a[6] != 0 && !p.writes(a[6], le64(n)) && err == 0 {
		err = -eFAULT
	}
	if a[7] != 0 && !p.writes(a[7], le32(cid)) && err == 0 {
		err = -eFAULT
	}
	return err
}

// tcp_usr_connectx_common and udp_connectx_common apply the interface and
// source address before connecting. TCP with initial data queues the bytes
// before the handshake finishes, even on a nonblocking socket.
func (p *Process) connectInitial(f *socketFD, from, to []uint64, scope, flags uint32, parts []stretch, size uint64) (uint64, uint32, int64) {
	s := f.sock
	s.usedBy(p)
	t, u := s.tcpProto(), s.udpProto()
	switch {
	case t == nil && u == nil:
		// soconnectxlocked checks state before calling the protocol's
		// pru_connectx_notsupp. It disconnects a datagram socket first,
		// leaving the peer's reverse association intact (tcpx.c).
		// One denied going out is refused before that, as measured (soconnectxlocked).
		switch v := s.proto.(type) {
		case *localStream:
			switch {
			case v.listening || v.defunct:
			case s.restrictions&restrictOut != 0:
				return 0, 0, -ePERM
			case !v.lone:
				return 0, 0, -eISCONN
			}
			return 0, 0, -eOPNOTSUPP
		case *datagrams:
			if s.restrictions&restrictOut != 0 {
				return 0, 0, -ePERM
			}
			s.disconnect()
			return 0, 0, -eOPNOTSUPP
		case *icmp:
			if !v.connected && v.host == nil {
				return 0, 0, -eOPNOTSUPP
			}
		case *eventSock:
			return 0, 0, -eOPNOTSUPP
		case *kernControl:
			if v.connected() { // PR_CONNREQUIRED even for SOCK_DGRAM
				return 0, 0, -eISCONN
			}
			return 0, 0, -eOPNOTSUPP
		}
		p.unimplemented("connectx of an unmeasured socket protocol or connection state", to)
		return 0, 0, -eNOSYS
	case t != nil && t.state != tcpFresh:
		return 0, 0, p.tcpConnect(f, to, true)
	case s.restrictions&restrictOut != 0: // before the interface and the address it is from are taken
		return 0, 0, -ePERM
	case u != nil && u.host != nil:
		p.unimplemented("connectx on an outbound UDP socket", to)
		return 0, 0, -eNOSYS
	case u != nil && u.connected:
		u.disconnect()
	}
	if scope != 0 {
		if scope > 1 && scope == p.m.outsideIndex() {
			p.unimplemented("connectx scoped to an external interface", to)
			return 0, 0, -eNOSYS
		}
		if err := s.bindLoopbackInterface(scope); err != 0 {
			return 0, 0, err
		}
	}
	if from[1] != 0 {
		if err := s.proto.bind(p, s, from); err != 0 {
			return 0, 0, err
		}
	}
	var result int64
	if t != nil {
		const resumeOnReadWrite = 1
		if parts == nil && flags&resumeOnReadWrite != 0 {
			p.unimplemented("TCP connectx deferred until read or write", to)
			return 0, 0, -eNOSYS
		}
		if parts != nil {
			_, where, _, err := p.tcpWhere(t, to, "connect")
			if err == 0 && where == toElse && p.m.cfg.Network {
				p.unimplemented("TCP connectx with initial data beyond loopback", to)
				return 0, 0, -eNOSYS
			}
			if size > uint64(t.sends()) {
				p.unimplemented("TCP connectx spanning multiple send buffers", to)
				return 0, 0, -eNOSYS
			}
		}
		result = p.tcpConnectData(f, to, true, parts)
	} else {
		result = p.udpConnectAddress(s, to, true)
	}
	if result != 0 && (t == nil || result != -eINPROGRESS && result != -eCONNREFUSED) {
		return 0, 0, result
	}
	if parts == nil {
		return 0, 1, result
	}
	if t != nil && t.state == tcpRefused {
		// The queued bytes were counted before the reset arrived.
		return size, uint32(truth(result == -eCONNREFUSED)), result
	}
	if u != nil && (size > uint64(u.sends) || size > 65535) {
		u.disconnect()
		return 0, 0, -eMSGSIZE
	}
	data := make([]byte, 0, size)
	for _, v := range parts {
		if u != nil && !p.readableAll(v.addr, v.size) {
			u.disconnect()
			return 0, 0, -eFAULT
		}
		data = append(data, p.read(v.addr, v.size)...)
	}
	n := s.proto.send(p, f, data, 0, false)
	if n < 0 {
		if u != nil {
			u.disconnect()
		}
		return 0, 0, n
	}
	// A nonblocking initial send returns EINPROGRESS inside the TCP
	// protocol. With no data, only the later handshake wait returns it.
	return uint64(n), uint32(truth(result == 0)), result
}
