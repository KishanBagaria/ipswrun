package emulator

// SIOCGCONNINFO takes a so_cinforeq64. in_getconninfo and in6_getconninfo
// use the same copyout rules for the two addresses and for TCP's auxiliary
// record. A zero length asks for the size. A nonzero length with no pointer
// is left alone. A short buffer gets the prefix that fits (macOS 27.3.1).
type connInfo struct {
	flags, ifindex uint32
	failed         int64
	src, dst, tcp  []byte
}

func (p *Process) connRequest(addr uint64) []byte {
	b := append([]byte(nil), p.read(addr, 64)...)
	if id := le.Uint32(b); id != 0 && id != 1 && id != ^uint32(0) {
		return nil
	}
	return b
}

func (p *Process) writeConnInfo(addr uint64, b []byte, ci connInfo) int64 {
	le.PutUint32(b[4:], ci.flags)
	le.PutUint32(b[8:], ci.ifindex)
	le.PutUint32(b[12:], uint32(ci.failed)) // reading so_error here does not clear it
	put := func(at int, data []byte) {
		ptr, room := le.Uint64(b[at:]), le.Uint32(b[at+8:])
		switch {
		case room == 0:
			le.PutUint32(b[at+8:], uint32(len(data)))
		case ptr != 0:
			n := min(int(room), len(data))
			p.write(ptr, data[:n])
			le.PutUint32(b[at+8:], uint32(n))
		}
	}
	put(16, ci.src)
	put(32, ci.dst)
	if ci.tcp != nil {
		le.PutUint32(b[44:], 1) // CIAUX_TCP
		put(48, ci.tcp)
	} else {
		le.PutUint32(b[44:], 0)
		le.PutUint32(b[56:], 0)
	}
	p.write(addr, b)
	return 0
}

// CIF_BOUND_IP and CIF_BOUND_PORT reflect the PCB's INP_INADDR_ANY and
// INP_ANONPORT flags, not whether either field of getsockname is nonzero.
// A socket just made has both CIF bits. A passive open has both too.
func connFlags(connected, fromAny, anonymous, boundIf bool) uint32 {
	var flags uint32
	if connected {
		flags = 0x82 // CIF_CONNECTED | CIF_PREFERRED
	}
	if boundIf {
		flags |= 0x10
	}
	if !fromAny {
		flags |= 0x20
	}
	if !anonymous {
		flags |= 0x40
	}
	return flags
}

// The ioctl reads the PCB address directly. A mapped socket has just
// the low four bytes of the IPv6 address set, without the ffff marker.
func pcbAddress(name []byte) []byte {
	if len(name) == 28 && [12]byte(name[8:20]) == [12]byte{10: 0xff, 11: 0xff} {
		name = append([]byte(nil), name...)
		name[18], name[19] = 0, 0
	}
	return name
}

func (p *Process) udpConnInfo(u *udp, addr uint64) int64 {
	b := p.connRequest(addr)
	if b == nil {
		return -eINVAL
	}
	ci := connInfo{
		flags:  connFlags(u.connected, u.info.FromAny, u.info.Anonymous, u.kept[u.interfaceKey()] != 0),
		failed: u.failed,
		src:    pcbAddress(u.name()),
		dst:    u.address(0, true, false),
	}
	if u.connected {
		dst := u.distant
		if dst == nil {
			dst = u.address(u.far, false, u.farOlder)
		}
		ci.dst = pcbAddress(dst)
	}
	ci.ifindex = u.info.LastOutIf
	return p.writeConnInfo(addr, b, ci)
}

func (p *Process) tcpConnInfo(s *socket, a []uint64) int64 {
	b := p.connRequest(a[2])
	if b == nil {
		return -eINVAL
	}
	t := s.tcpProto()
	info, ok := p.m.tcpInfo(s, 0x200)
	if !ok || len(info) < 64 {
		p.unimplemented("SIOCGCONNINFO without TCP connection history", a)
		return -eNOSYS
	}
	ci := connInfo{failed: t.failed, tcp: info}
	connected := t.state == tcpConnected && !t.finDeaf && t.waits.IsZero()
	ci.flags = connFlags(connected, t.fromAny, t.anonymous, t.ifscope != 0)
	ci.ifindex = le.Uint32(info[60:])
	ci.src = t.named(t.port, t.port == 0 || t.any, true, t.linkLocal)
	remoteLinkLocal := t.linkLocal
	if s.peer != nil {
		remoteLinkLocal = s.peer.tcpProto().linkLocal
	}
	ci.dst = t.named(t.far, t.far == 0, true, remoteLinkLocal)
	if t.host != nil {
		ci.flags = connFlags(connected, true, true, t.ifscope != 0)
		ci.ifindex = p.m.outsideIndex()
		if t.local != nil {
			ci.src = t.local
		}
		if t.distant != nil {
			ci.dst = t.distant
		}
	}
	return p.writeConnInfo(a[2], b, ci)
}
