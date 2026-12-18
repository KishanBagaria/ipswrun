package emulator

// IP_BOUND_IF and IPV6_BOUND_IF both operate on inp_boundifp. XNU checks
// the socket domain on get, and the current PCB family as well on set.
// In particular, a mapped IPv6 bind leaves only INP_IPV4 (tcpbind.c).
func boundInterfaceOption(a []uint64) bool {
	return a[1] == 0 && a[2] == optionIPBoundIf || a[1] == levelSix && a[2] == optionIPv6BoundIf
}

func (u *udp) interfaceKey() [2]uint64 {
	if u.six {
		return [2]uint64{levelSix, optionIPv6BoundIf}
	}
	return [2]uint64{0, optionIPBoundIf}
}

// bindLoopbackInterface is inp_bindif for the isolated guest. Zero removes
// the binding. As in XNU, a failed lookup preserves the previous binding.
func (s *socket) bindLoopbackInterface(index uint32) int64 {
	if index > 1 {
		return -eNXIO
	}
	switch v := s.proto.(type) {
	case *tcp:
		v.ifscope = index
	case *udp:
		v.kept[v.interfaceKey()] = index
	default:
		return -eINVAL
	}
	return 0
}

func (p *Process) setBoundInterface(s *socket, a []uint64, six, mapped, outbound bool) int64 {
	if (a[1] == levelSix) != six || mapped || a[4] < 4 {
		return -eINVAL
	}
	if !p.readableAll(a[3], 4) {
		return -eFAULT
	}
	index := p.u32(a[3])
	if u, ok := s.proto.(*udp); ok && index > 1 && p.m.cardIndexed(index) != nil {
		// The card's interface, by which everything the machine sends beyond it goes, and
		// which it takes all it receives by: a datagram to the loopback is still sent and
		// taken there, as measured (macOS 27.3).
		u.kept[u.interfaceKey()] = index
		return 0
	}
	if index > 1 && index == p.m.outsideIndex() || index == 1 && outbound {
		p.unimplemented("binding an Internet socket to an interface across the host network boundary", a)
		return -eNOSYS
	}
	return s.bindLoopbackInterface(index)
}
