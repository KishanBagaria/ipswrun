package emulator

import "time"

// State that cannot be recovered from the current port, address or buffer
// sizes. The PCB generation is shared by IPv4 and IPv6 (in_pcb.c).
type udpPCBInfo struct {
	Generation                  uint64
	LastOutIf                   uint32 // inp_last_outifp, also reported by SIOCGCONNINFO
	Anonymous, FromAny          bool
	SendResized, ReceiveResized bool
}

// XNU in_pcb.h, as exercised in tests/kernel/proc/procudp.c.
func (u *udp) pcbFlags() uint32 {
	flags := uint32(0x00800000) // IN6P_AUTOFLOWLABEL, also on AF_INET
	if u.info.Anonymous {
		flags |= 0x40
	}
	if u.info.FromAny {
		flags |= 0x800
	}
	if u.kept[u.interfaceKey()] != 0 {
		flags |= 0x4000
	}
	if u.only {
		flags |= 0x8000
	}
	for _, opt := range []struct {
		level, option uint64
		flag          uint32
	}{
		{0, 7, 4}, {0, 20, 0x80}, {0, 24, 0x1000}, {0, 26, 0x08000000}, {0, 27, 0x400000},
		{levelSix, 61, 0x10000}, {levelSix, 37, 0x20000}, {levelSix, 35, 0x400000},
	} {
		if u.kept[[2]uint64{opt.level, opt.option}] != 0 {
			flags |= opt.flag
		}
	}
	flags |= (u.kept[[2]uint64{0, 19}] | u.kept[[2]uint64{levelSix, 14}]) << 4
	return flags
}

// The IPv4 address occupies the last four bytes of in_sockinfo's union,
// even for mapped IPv6 endpoints. The ports are in network byte order.
func udpInfoAddress(port, address, name []byte, older bool) {
	copy(port, name[2:4])
	switch {
	case len(name) == 16:
		copy(address[12:], name[4:8])
	case older:
		copy(address[12:], name[20:24])
	default:
		copy(address, name[8:24])
	}
}

func (u *udp) fillPCB(in []byte) {
	udpInfoAddress(in[4:], in[48:], u.name(), u.mapped)
	if u.connected {
		udpInfoAddress(in, in[32:], u.address(u.far, false, u.farOlder), u.farOlder)
	}
	le.PutUint64(in[8:], u.info.Generation)
	le.PutUint32(in[16:], u.pcbFlags())
	in[24], in[25], in[64] = 1, byte(u.kept[[2]uint64{0, 4}]), byte(u.kept[[2]uint64{0, 3}])
	if u.six {
		switch {
		case u.mapped || u.far != 0 && u.farOlder:
			in[24] = 5 // INP_IPV4 | INP_V4MAPPEDV6
		case u.only || u.far != 0 || u.port != 0 && !u.any:
			in[24] = 2
		default:
			in[24] = 3
		}
		le.PutUint32(in[72:], ^uint32(0)) // in6p_cksum
		hops, ok := u.kept[[2]uint64{levelSix, 4}]
		if !ok {
			hops = ^uint32(0)
		} else {
			in[25] = byte(hops)
		}
		le.PutUint16(in[78:], uint16(hops))
	}
}

// Each small loopback datagram occupies an address and a data mbuf,
// plus the destination when flow tracking has begun. Empty IPv4 sends
// have a separate header mbuf. Larger sends depend on the sender's route
// cache at send time (sosend, udp_output and udp6_output).
func (m *Machine) udpQueueMemory(u *udp) (int, bool) {
	total := 0
	for _, d := range u.waiting {
		layout := m.localMbufs()
		if !layout.known() || len(d.stamp)+len(d.contStamp)+len(d.beside)+len(d.from) != 0 || len(d.data) > layout.mhlen-52 {
			return 0, false
		}
		total += 2 * layout.size
		if d.overhead > 28 {
			total += layout.size
		}
		if d.older && len(d.data) == 0 {
			total += layout.size
		}
	}
	return total, true
}

func udpBufferInfo(b []byte, high, low uint32, flags uint16, resized bool, timeout time.Duration) {
	if resized {
		flags |= 0x200
	}
	le.PutUint32(b[4:], high)
	le.PutUint32(b[12:], high*8)
	le.PutUint32(b[16:], low)
	le.PutUint16(b[20:], flags)
	ticks := uint16(timeout / (10 * time.Millisecond))
	if ticks == 0 && timeout%time.Second != 0 {
		ticks = 1
	}
	le.PutUint16(b[22:], ticks)
}

func (p *Process) procUDPInfo(f *socketFD, u *udp, out []byte, buf uint64, a []uint64) int64 {
	if u.info.Generation == 0 || u.host != nil || u.local != nil || u.distant != nil || u.older || len(u.mcast4)+len(u.mcast6) != 0 {
		p.unimplemented("proc_info UDP with unmeasured PCB state", a)
		return -eNOSYS
	}
	memory, ok := p.m.udpQueueMemory(u)
	if !ok {
		p.unimplemented("proc_info UDP with unknown receive mbuf layout", a)
		return -eNOSYS
	}
	s := f.sock
	socketHandles(out[160:], s)
	le.PutUint32(out[176:], socketDatagram)
	le.PutUint32(out[180:], 17)
	le.PutUint32(out[184:], domainInternet)
	if u.six {
		le.PutUint32(out[184:], domainSix)
	}
	var options, state uint16
	if u.reuse {
		options |= optionReuse
	}
	if u.share {
		options |= optionShare
	}
	for _, opt := range []uint64{optionAlive, 0x10, 0x20, optionStamp} {
		if u.kept[[2]uint64{levelSocket, opt}] != 0 {
			options |= uint16(opt)
		}
	}
	if u.connected {
		state |= 2
	}
	if f.flags&flagNonblock != 0 {
		state |= 0x100
	}
	if s.cantSend {
		state |= 0x10
	}
	receive := uint16(4)
	if s.cantReceive {
		state |= 0x20
		receive |= 0x80
	}
	le.PutUint16(out[188:], options)
	le.PutUint16(out[192:], state)
	le.PutUint16(out[202:], uint16(u.failed))
	count, _ := u.queuedBytes()
	le.PutUint32(out[208:], uint32(count))
	le.PutUint32(out[216:], uint32(memory))
	udpBufferInfo(out[208:], u.takes, u.kept[[2]uint64{levelSocket, optionReceiveLeast}], receive, u.info.ReceiveResized, u.gives[1])
	udpBufferInfo(out[232:], u.sends, u.kept[[2]uint64{levelSocket, optionSendLeast}], 0, u.info.SendResized, u.gives[0])
	le.PutUint32(out[256:], 1) // SOCKINFO_IN
	u.fillPCB(out[264:])
	return p.writeSocketInfo(s, out, buf)
}
