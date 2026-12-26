package emulator

import "golang.org/x/sys/unix"

// Outbound UDP beyond the machine for runs given --network (Config.Network): mirrors
// outbound.go for TCP. When a UDP socket connects or sends to an address beyond the machine,
// it opens a non-blocking host UDP socket, forwards sends through the host's kernel, and runs
// a background reader goroutine that posts incoming datagrams back onto the machine thread.

func (p *Process) udpEnsureHost(s *socket) (*outboundDgram, func(), int64) {
	u := s.udpProto()
	m := p.m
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
			onError:    func(mapped int64) { u.failed = mapped },
			onPacket: func(payload, fromName []byte) bool {
				if s.cantReceive {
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
				var port uint16
				if len(fromName) >= 4 {
					port = uint16(fromName[2])<<8 | uint16(fromName[3])
				}
				stamp, contStamp, rest := m.udpBeside(u, 0, 64)
				u.waiting = append(u.waiting, udpDatagram{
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

// refreshLocal takes the name the host's kernel gave o's socket as the guest's socket's own.
func (u *udp) refreshLocal(m *Machine, s *socket, o *outboundDgram) {
	var sa unix.Sockaddr
	_ = o.control(func(fd int) {
		sa, _ = unix.Getsockname(fd)
	})
	if name := m.ownName(darwinName(sa)); name != nil {
		name = m.ownNameOfNameServer(u, name)
		m.udpDropPort(s)
		u.ephemeral = false
		u.info.Anonymous = true
		u.local = name
		u.port = uint16(name[2])<<8 | uint16(name[3])
	}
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
	if u.host == nil && u.port != 0 && !(u.any && u.ephemeral) {
		p.udpStops(s, what+" beyond this machine from a socket that already has a local port", nil)
		return false
	}
	return true
}

func (p *Process) udpOutboundConnect(s *socket, addr, size uint64) int64 {
	u := s.udpProto()
	rawAddr := p.read(addr, size)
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
	u.connected, u.info.FromAny, u.info.LastOutIf = true, true, 0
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
