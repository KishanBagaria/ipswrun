package emulator

import "golang.org/x/sys/unix"

// Outbound UDP beyond the machine for runs given --network (Config.Network): mirrors
// outbound.go for TCP. When a UDP socket connects or sends to an address beyond the machine,
// it opens a non-blocking host UDP socket, forwards sends through the host's kernel, and runs
// a goroutine that tells the machine when to read the host socket.

func (p *Process) udpEnsureHost(s *socket) (*outboundDgram, func(), int64) {
	u := s.udpProto()
	m := p.m
	// A send can assign the first port. Check for exhaustion before
	// handing the datagram to the host. A free port is guaranteed
	// until refreshLocal since neither host call yields the machine.
	if u.port == 0 && len(m.udpPorts) >= 65536-firstChosenPort && m.udpChosen() == 0 {
		return nil, nil, -eADDRNOTAVAIL
	}
	return p.ensureDgramHost(&u.host, s, func() dgramHostConfig {
		return dgramHostConfig{
			six:        u.six,
			onlySix:    u.only,
			proto:      unix.IPPROTO_UDP,
			bufSize:    65535 - 8 + 1,
			name:       "udp",
			what:       "UDP",
			defaultErr: eHOSTUNREACH,
			kept:       u.kept,
			onError: func(mapped int64) {
				if !u.connected || u.outsidePeer() {
					u.failed = mapped
				}
			},
			onPacket: func(payload, fromName []byte) bool {
				if s.cantReceive || u.connected && !u.outsidePeer() {
					return false
				}
				// Respect SO_RCVBUF so an unread outbound UDP socket cannot grow without bound.
				if len(u.waiting) > 0 {
					queued := uint64(len(payload)) + 16
					for _, d := range u.waiting {
						queued += uint64(len(d.data)) + 16
					}
					if queued > uint64(u.takes) {
						return false
					}
				}
				fromName = m.fromBeyond(u, fromName)
				if fromName == nil && u.distant != nil {
					fromName = append([]byte(nil), u.distant...)
				}
				if u.connected && !sameUDPSource(fromName, u.distant) {
					return false
				}
				var port uint16
				if len(fromName) >= 4 {
					port = uint16(fromName[2])<<8 | uint16(fromName[3])
				}
				stamp, contStamp, rest := m.udpBeside(u, 0, 64)
				u.enqueuePacket(udpDatagram{
					overhead:  u.recordOverhead(m),
					data:      payload,
					port:      port,
					older:     !u.six,
					from:      fromName,
					stamp:     stamp,
					contStamp: contStamp,
					beside:    rest,
				})
				return true
			},
		}
	})
}

// A packet can enter the host socket between disconnect and connect.
// Compare addresses and ports, ignoring padding and the IPv6 flow label.
func sameUDPSource(from, peer []byte) bool {
	if len(from) != len(peer) {
		return false
	}
	switch len(from) {
	case 16:
		return [7]byte(from[1:8]) == [7]byte(peer[1:8])
	case 28:
		return [3]byte(from[1:4]) == [3]byte(peer[1:4]) && [20]byte(from[8:]) == [20]byte(peer[8:])
	}
	return false
}

// A host socket can stay open across connections to loopback peers.
// A saved outside association, conversely, has no open host socket.
func (u *udp) outsidePeer() bool {
	return u.connected && u.local != nil && u.distant != nil
}

// A receive-first protocol can be waiting for an unsolicited packet
// without ever having sent on this socket. Keep the host binding alive
// while a thread or an enabled read filter is waiting for it.
func (m *Machine) udpReadPending(s *socket) bool {
	for _, p := range m.procs {
		if p.exited {
			continue
		}
		same := func(f fd) bool {
			sf, ok := f.(*socketFD)
			return ok && sf.sock == s
		}
		for _, t := range p.threads {
			if t.state != waiting {
				continue
			}
			if t.kind == waitPipe && t.pipeOp != nil && !t.pipeOp.sending && same(t.pipeOp.f) {
				return true
			}
			if t.polling != nil {
				for b := t.polling.entries; len(b) >= 8; b = b[8:] {
					if le.Uint16(b[4:])&(pollReading|pollHangup) != 0 && same(p.fds[uint64(le.Uint32(b))]) {
						return true
					}
				}
			}
			if t.selecting != nil {
				set := t.selecting.asked[0]
				for n, f := range p.fds {
					if n/8 < uint64(len(set)) && set[n/8]>>(n%8)&1 != 0 && same(f) {
						return true
					}
				}
			}
		}
		// A user kqueue can itself be watched by poll or another kqueue.
		for _, f := range p.fds {
			if q, ok := f.(*userKqueue); ok {
				for _, note := range q.notes {
					if !note.disabled && !note.vanished && note.event.filter == filterRead && same(p.fds[note.event.ident]) {
						return true
					}
				}
			}
		}
		for _, q := range p.kqueues {
			for key, w := range q.pipes {
				if w.flags&evDisable == 0 && key.filter == filterRead && same(p.fds[key.ident]) {
					return true
				}
			}
		}
	}
	return false
}

// udp_output picks a source for a send without changing the wildcard
// binding (bsd/netinet/udp_usrreq.c). The same port continues to receive
// on loopback, and is reserved against other binds until close.
func (u *udp) refreshLocal(m *Machine, s *socket, o *outboundDgram) {
	var sa unix.Sockaddr
	_ = o.control(func(fd int) {
		sa, _ = unix.Getsockname(fd)
	})
	name := m.ownName(darwinName(sa))
	if len(name) < 4 || be16(name[2:]) == 0 {
		stopf("no local port after a host UDP send or connect")
	}
	m.udpHostName(s, m.ownNameOfNameServer(u, name))
}

func (m *Machine) udpHostName(s *socket, name []byte) {
	u := s.udpProto()
	if u.port == 0 {
		port := be16(name[2:])
		if port < firstChosenPort || len(m.udpPorts[port]) != 0 {
			port = m.udpChosen()
		}
		u.info.Anonymous = true
		m.udpHold(s, port, true)
	}
	// limit(diverge): The host may translate a UDP source port already assigned in the guest, occupied in the guest or outside its ephemeral range.
	name[2], name[3] = byte(u.port>>8), byte(u.port)
	u.local = name
}

func (p *Process) udpOutboundCheck(s *socket, rawAddr []byte, what string) bool {
	u := s.udpProto()
	if u.six {
		if le.Uint32(rawAddr[24:]) != 0 {
			p.udpStops(s, what+" to an address with a scope beyond this machine", nil)
			return false
		}
		if [12]byte(rawAddr[8:20]) == [12]byte{10: 0xFF, 11: 0xFF} {
			p.udpStops(s, what+" to an address of the older domain said in the newer beyond this machine", nil)
			return false
		}
	}
	switch {
	case u.kept[u.interfaceKey()] == 1:
		p.udpStops(s, what+" beyond this machine from a loopback-bound socket", nil)
		return false
	case u.host == nil && u.port == 0 && (u.kept[[2]uint64{0, 19}] == 2 || u.kept[[2]uint64{levelSix, 14}] == 2):
		p.udpStops(s, what+" beyond this machine from a socket that is to have a port below 1024", nil)
		return false
	case u.kept[[2]uint64{0, 26}] != 0: // what is said beside a datagram is the loopback's (see udpBeside)
		p.udpStops(s, what+" beyond this machine by a socket to be told how each datagram came (IP_RECVPKTINFO)", nil)
		return false
	}
	anonymous := u.ephemeral || u.info.Anonymous && u.port >= firstChosenPort
	if u.host == nil && u.local == nil && u.port != 0 && !(u.any && anonymous) {
		p.udpStops(s, what+" beyond this machine from a socket that already has a local port", nil)
		return false
	}
	return true
}

func (p *Process) udpOutboundConnect(s *socket, addr, size uint64) int64 {
	return p.udpConnectHost(s, p.read(addr, size))
}

func (p *Process) udpConnectHost(s *socket, rawAddr []byte) int64 {
	u := s.udpProto()
	if !p.udpOutboundCheck(s, rawAddr, "connect") {
		return -eNOSYS
	}
	port := uint16(rawAddr[2])<<8 | uint16(rawAddr[3])
	if port == 0 {
		return -eADDRNOTAVAIL
	}
	to := p.beyondUDP(u, rawAddr)
	if to == nil {
		return -eNOSYS
	}
	o, undo, errno := p.udpEnsureHost(s)
	if errno != 0 {
		return errno
	}
	if errno := o.connect(to); errno != 0 {
		undo()
		return errno
	}
	u.refreshLocal(p.m, s, o)
	o.start()
	u.connected, u.any, u.info.FromAny, u.info.LastOutIf = true, false, true, 0
	u.distant = rawAddr
	u.far = port
	u.farOlder = !u.six
	failed := u.failed
	u.failed = 0
	return -failed
}

func (p *Process) udpOutboundSend(s *socket, data []byte, addr, size uint64) int64 {
	u := s.udpProto()
	var sa unix.Sockaddr
	if addr == 0 && u.host == nil {
		// A saved external peer must never resolve to the guest's
		// loopback just because the host descriptor did not survive.
		if !p.m.cfg.Network {
			p.udpStops(s, "a saved outside UDP peer without --network", nil)
			return -eNOSYS
		}
		if err := p.udpConnectHost(s, u.distant); err != 0 {
			return err
		}
	}
	if addr != 0 {
		rawAddr := p.read(addr, size)
		if !p.udpOutboundCheck(s, rawAddr, "a send") {
			return -eNOSYS
		}
		if uint16(rawAddr[2])<<8|uint16(rawAddr[3]) == 0 {
			return -eADDRNOTAVAIL
		}
		if sa = p.beyondUDP(u, rawAddr); sa == nil {
			return -eNOSYS
		}
	}
	o, undo, errno := p.udpEnsureHost(s)
	if errno != 0 {
		return errno
	}
	n := o.send(data, sa, false)
	if n < 0 {
		undo()
		return n
	}
	if u.local == nil {
		u.refreshLocal(p.m, s, o)
	}
	u.sent, u.info.LastOutIf = true, p.m.outsideIndex()
	u.info.Headroom = udpRoomExternal
	o.start()
	return n
}
