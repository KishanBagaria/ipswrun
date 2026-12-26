package emulator

// What the machine takes of the frames its card receives, beside bpf and network driver sockets
// (bpf.go, ndrv.go): an ARP reply, and a UDP datagram of IPv4 to its address or to all, for the
// socket that has the port. What else comes in stops and names itself.

// cardInput takes a frame the interface received, and says whether it was taken.
func (m *Machine) cardInput(i *kextIfnet, f []byte) bool {
	if len(f) < 14 {
		return false
	}
	switch be16(f[12:]) {
	case 0x0806:
		// limit(divergence): the machine keeps no table of its neighbours: an ARP reply is taken by bpf only, and adds no entry (netstat -rn shows none)
		return len(f) >= 42 && be16(f[20:]) == 2
	case 0x0800:
		return m.cardInput4(i, f)
	}
	return false
}

// cardInput4 is ip_input and udp_input of a datagram the interface received: to the machine's
// address, or to all, whole, with no options, its checksums right.
func (m *Machine) cardInput4(i *kextIfnet, f []byte) bool {
	ip := f[14:]
	if len(ip) < 28 || ip[0] != 0x45 || ip[9] != 17 || be16(ip[6:])&0x3fff != 0 || int(be16(ip[2:])) > len(ip) || be16(ip[2:]) < 28 || inetSum(ip[:20]) != 0 {
		return false
	}
	ip = ip[:be16(ip[2:])]
	to := [4]byte(ip[16:20])
	mine := to == [4]byte{255, 255, 255, 255}
	for _, a := range i.in4 {
		mine = mine || a.addr == to || a.broad == to
	}
	u := ip[20:]
	// A BOOTP reply comes to an interface being configured whatever its address
	// (ip_input's IFEF_AUTOCONFIGURING).
	mine = mine || i.eflags&ifefAutoconfiguring != 0 && be16(u[2:]) == 68
	if !mine {
		return false
	}
	if int(be16(u[4:])) != len(u) {
		return false
	}
	if be16(u[6:]) != 0 && inetSum(ip[12:20], []byte{0, 17}, be16b(uint16(len(u))), u) != 0 {
		return false
	}
	port := be16(u[2:])
	var takers []*socket
	for _, s := range m.udpPorts[port] {
		if u := s.udpProto(); !u.six && u.any && !s.cantReceive && u.local == nil && (u.kept[u.interfaceKey()] == 0 || u.kept[u.interfaceKey()] == i.index) { // not bound to another interface (IP_BOUND_IF)
			takers = append(takers, s)
		}
	}
	switch {
	case len(takers) == 0 && to == [4]byte{255, 255, 255, 255}:
		return true // nobody has the port: dropped, as udp_input drops a broadcast
	case len(takers) != 1:
		return false
	}
	s := takers[0]
	from := sockaddrIn([4]byte(ip[12:16]))
	copy(from[2:4], u[:2])
	sp := s.udpProto()
	stamp, contStamp, rest, ok := m.cardBeside(i, sp, to, ip[8])
	if !ok {
		return false
	}
	sp.waiting = append(sp.waiting, udpDatagram{
		overhead: sp.recordOverhead(m), data: append([]byte(nil), u[8:]...), port: be16(u),
		older: true, from: from, stamp: stamp, contStamp: contStamp, beside: rest,
	})
	// udp_input wakes the socket, its edge-triggered filters and its SIGIO, as a datagram of
	// the machine's own does.
	s.pair.changes++
	s.networkWake(m, true, false)
	m.streamChanged(s.pair.id)
	return true
}

// cardBeside is what is said beside a datagram the card received, of what the socket asked:
// when it came, where it was sent and by which interface (ip_savecontrol); asked anything else
// beside, it is not modelled.
func (m *Machine) cardBeside(i *kextIfnet, u *udp, to [4]byte, ttl byte) (stamp, contStamp, rest []byte, ok bool) {
	group := to[0] >= 224 && to[0] <= 239
	for key, v := range u.kept {
		if v != 0 && (key == [2]uint64{0, 26} && !group || key == [2]uint64{0, 27}) {
			return nil, nil, nil, false
		}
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
	if u.kept[[2]uint64{0, 7}] != 0 { // IP_RECVDSTADDR
		add(0, 7, to[:])
	}
	if u.kept[[2]uint64{0, 20}] != 0 { // IP_RECVIF: the interface's link address, as the kernel keeps it
		add(0, 20, (*Process)(nil).linkAddress(i))
	}
	if u.kept[[2]uint64{0, 24}] != 0 { // IP_RECVTTL
		add(0, 24, []byte{ttl})
	}
	if u.kept[[2]uint64{0, 26}] != 0 { // IP_RECVPKTINFO of a datagram to a group: the interface, no address of its own, and the group, as measured on macOS 27.3
		add(0, 26, append(le32(i.index, 0), to[:]...))
	}
	return stamp, contStamp, rest, true
}
