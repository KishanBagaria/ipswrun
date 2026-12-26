package emulator

import (
	"encoding/binary"
)

// What a socket of the Internet sends to a group by the card's interface, as multicast DNS
// does (mDNSResponder, by en0, of both domains): ip_output and ip6_output of a datagram to a
// group, put on the wire by the card, and the copy the kernel loops back to the machine's own
// sockets in the group on that interface (ip_mloopback, ip6_mloopback). As measured of the VM's
// en0 on macOS 27.3, by a probe and by tcpdump there: the frame goes to the group's link
// address from the card's; of the older domain from the interface's address, with an
// identification chosen at random, no fragmenting forbidden, the time to live told for groups
// (1 at first) and the datagram's checksum; of the newer from its link-local address, with the
// socket's flow label, chosen at random at its first datagram, and the hops told for groups.
// The copy comes from that address at the sender's port, to every socket at the port in the
// group on that interface, the sender's too, unless it was told not to (IP_MULTICAST_LOOP,
// IPV6_MULTICAST_LOOP), and one bound to an interface (IP_BOUND_IF, IPV6_BOUND_IF), the
// loopback's too; of a group it is not in, nobody gets one. A sender with no port is given one.
//
// limit(divergence): joining or leaving a group on the card sends no IGMP or MLD report, where a Mac sends IGMPv3's (to 224.0.0.22, repeated) and MLDv2's; only bpf and the network would see them
// limit(divergence): the shared network's host takes part in multicast DNS (the VM measured hears its queries on en0), which is not modelled: nothing comes to the machine's groups from it

// cardOfAddress is the card's interface whose address of the older domain is the one kept as
// IP_MULTICAST_IF keeps it (four bytes in the machine's order), or nil.
func (m *Machine) cardOfAddress(v uint32) *kextIfnet {
	if v == 0 || v == loopbackOlder {
		return nil
	}
	for _, i := range m.cardInterfaces {
		if !i.attached {
			continue
		}
		for _, a := range i.in4 {
			if le.Uint32(a.addr[:]) == v {
				return i
			}
		}
	}
	return nil
}

// firstCardAddressed is the first of the card's interfaces that has an address of the older
// domain, or nil.
func (m *Machine) firstCardAddressed() *kextIfnet {
	for _, i := range m.cardInterfaces {
		if i.attached && len(i.in4) > 0 {
			return i
		}
	}
	return nil
}

// cardSendGroup sends data to a group at port by the card's interface via.
func (p *Process) cardSendGroup(f *socketFD, via *kextIfnet, group []byte, port uint16, data, beside []byte) (int64, bool) {
	s, u := f.sock, f.sock.udpProto()
	switch {
	case port == 0:
		return 0, false
	case len(beside) != 0:
		p.udpStops(s, "sendmsg to a group by the card with something beside the bytes", nil)
		return -eNOSYS, true
	case u.port != 0 && !u.any || u.mapped: // one with no port yet is given one at every address
		p.udpStops(s, "a datagram to a group by the card from a socket bound to one address", nil)
		return -eNOSYS, true
	}
	var src []byte
	if u.six {
		ll := via.linkLocal6()
		if ll == nil {
			p.udpStops(s, "a datagram to a group by the card, whose interface has no link-local address yet", nil)
			return -eNOSYS, true
		}
		src = ll.addr[:]
	} else {
		src = via.in4[0].addr[:]
	}
	head := 20
	if u.six {
		head = 40
	}
	if head+8+len(data) > int(via.mtu) {
		p.udpStops(s, "a datagram to a group larger than the card's MTU, which the kernel would fragment", nil)
		return -eNOSYS, true
	}
	if errno := p.udpPlaced(s); errno != 0 {
		return errno, true
	}
	p.m.nstatMulticast(s)
	service, hops := u.kept[[2]uint64{0, 3}], u.kept[[2]uint64{0, optionIPMulticastTTL}]
	if u.six {
		service, hops = u.kept[[2]uint64{levelSix, 36}], u.kept[[2]uint64{levelSix, optionIPv6MulticastHop}]
	}
	udpPart := make([]byte, 8, 8+len(data))
	binary.BigEndian.PutUint16(udpPart, u.port)
	binary.BigEndian.PutUint16(udpPart[2:], port)
	binary.BigEndian.PutUint16(udpPart[4:], uint16(8+len(data)))
	udpPart = append(udpPart, data...)
	var frame []byte
	if u.six {
		sum := inetSum(src, group, be32(uint32(len(udpPart))), []byte{0, 0, 0, 17}, udpPart)
		if sum == 0 {
			sum = 0xffff
		}
		binary.BigEndian.PutUint16(udpPart[6:], sum)
		ip := append(header6(service&0xff, chosenFlow(&u.flow), len(udpPart), 17, hops, [16]byte(src), [16]byte(group)), udpPart...)
		frame = append(append(groupMAC(group), via.lladdr...), 0x86, 0xdd)
		frame = append(frame, ip...)
	} else {
		sum := inetSum(src, group, []byte{0, 17}, be16b(uint16(len(udpPart))), udpPart)
		if sum == 0 {
			sum = 0xffff
		}
		binary.BigEndian.PutUint16(udpPart[6:], sum)
		id := randomBits(16) // ip_randomid
		ip := []byte{0x45, byte(service), 0, 0, byte(id >> 8), byte(id), 0, 0, byte(hops), 17, 0, 0}
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(udpPart)))
		ip = append(append(ip, src...), group...)
		binary.BigEndian.PutUint16(ip[10:], inetSum(ip))
		mac := []byte{0x01, 0x00, 0x5e, group[1] & 0x7f, group[2], group[3]}
		frame = append(append(mac, via.lladdr...), 0x08, 0x00)
		frame = append(append(frame, ip...), udpPart...)
	}
	p.m.cardSend(via, frame)
	u.info.LastOutIf = via.index

	comes := u.kept[[2]uint64{0, optionIPMulticastLoop}] != 0
	if u.six {
		comes = u.kept[[2]uint64{levelSix, optionIPv6MulticastLp}] != 0
	}
	if !comes {
		return int64(len(data)), true
	}
	var from []byte
	if u.six {
		from = make([]byte, 28)
		from[0], from[1] = 28, domainSix
		copy(from[8:24], src)
		le.PutUint32(from[24:], via.index)
	} else {
		from = sockaddrIn([4]byte(src))
	}
	binary.BigEndian.PutUint16(from[2:], u.port)
	for _, r := range append([]*socket(nil), p.m.udpPorts[port]...) {
		o := r.udpProto()
		in := !o.six && !u.six && o.mcast4[ipv4McastKey{multi: [4]byte(group), iface: [4]byte(src)}] ||
			o.six && u.six && o.mcast6[ipv6McastKey{addr: [16]byte(group), ifindex: via.index}]
		switch {
		case !in:
			continue
		case o.connected, !o.any, o.mapped, r.cantReceive, r.cantSend:
			p.udpStops(s, "a datagram to a group by the card with a socket in it that is connected, bound to one address, or receives no more", nil)
			return -eNOSYS, true
		}
		stamp, contStamp, rest, ok := p.m.cardBesideOf(via, o, group, byte(hops))
		if !ok {
			p.udpStops(s, "a datagram to a group by the card to a socket that asked for what is said beside it in a way not measured", nil)
			return -eNOSYS, true
		}
		p.m.nstatMulticast(r)
		lost, stops := r.udpRoom(len(data))
		if stops {
			p.udpStops(s, "a datagram to a socket that holds nearly all it can, or a thousand: where a Mac's begins to lose them", nil)
			return -eNOSYS, true
		}
		if lost {
			continue
		}
		o.waiting = append(o.waiting, udpDatagram{overhead: o.recordOverhead(p.m), data: append([]byte(nil), data...), port: u.port, older: !u.six,
			from: append([]byte(nil), from...), stamp: stamp, contStamp: contStamp, beside: rest})
		p.m.socketAsked(p, r)
		r.networkWake(p.m, true, false)
		p.socketChanged(r)
	}
	return int64(len(data)), true
}

// cardBesideOf is what is said beside a datagram that came by the card's interface to a socket
// of either domain: of the older as cardBeside says it, of the newer where it was sent and by
// which interface (IPV6_PKTINFO) and its hops (IPV6_HOPLIMIT), in that order, as measured of a
// datagram to a group on macOS 27.3; asked anything else, it is not modelled.
func (m *Machine) cardBesideOf(i *kextIfnet, u *udp, to []byte, hops byte) (stamp, contStamp, rest []byte, ok bool) {
	if !u.six {
		return m.cardBeside(i, u, [4]byte(to), hops)
	}
	if u.kept[[2]uint64{levelSix, 35}] != 0 { // IPV6_RECVTCLASS
		return nil, nil, nil, false
	}
	add := func(level, kind uint32, data []byte) {
		rest = append(rest, le32(uint32(besideHeader+len(data)), level, kind)...)
		rest = append(rest, data...)
		for len(rest)%4 != 0 {
			rest = append(rest, 0)
		}
	}
	stamp, contStamp, _ = m.udpBeside(&udp{kept: map[[2]uint64]uint32{
		{levelSocket, optionStamp}:           u.kept[[2]uint64{levelSocket, optionStamp}],
		{levelSocket, optionStampContinuous}: u.kept[[2]uint64{levelSocket, optionStampContinuous}],
	}}, 0, 0)
	if u.kept[[2]uint64{levelSix, 61}] != 0 {
		kind := uint32(46)
		if u.older {
			kind = optionIPv6OldPktInfo
		}
		add(levelSix, kind, append(append([]byte(nil), to...), le32(i.index)...))
	}
	if u.kept[[2]uint64{levelSix, 37}] != 0 {
		add(levelSix, 47, le32(uint32(hops)))
	}
	return stamp, contStamp, rest, true
}
