package emulator

import (
	"time"
)

// Datagram sockets of the Internet (UDP), of the older domain or the newer, between sockets
// of the machine itself: 127.0.0.1 and ::1. A kind of its own, and what it answers was measured
// of UDP on a Mac (macOS 27.2); what was not measured stops. A datagram is with the one it
// was sent to at once, where a Mac's is a moment later.

// udpDatagram is one that waits to be received: its bytes, the port it came from, and whether it
// came by the older domain.
type udpDatagram struct {
	headroom   udpHeadroom // sender's reservation when sosend built this packet
	multicast  bool        // a copy from ip_mloopback or ip6_mloopback
	legacyCopy bool        // the save did not distinguish the two delivery paths
	data       []byte
	port       uint16
	older      bool
	from       []byte // exact Darwin sockaddr for datagrams received from beyond the machine
	// The address and ancillary data count toward sb_cc at arrival, even
	// if the receiver changes options or disconnects before recvmsg.
	overhead                 int
	stamp, contStamp, beside []byte
}

type ipv6McastKey struct {
	addr    [16]byte
	ifindex uint32
}

type ipv4McastKey struct {
	multi [4]byte
	iface [4]byte
}

type udp struct {
	baseProto
	noDefunct bool // SOF_NODEFUNCT: told by root it is not to be taken from a process put to sleep
	info      udpPCBInfo
	six       bool // of the newer Internet domain (AF_INET6)
	// nameServer is the host's resolver the socket's datagrams to the card's network's name
	// server go to in its place (wireout.go), nil for none.
	nameServer *[4]byte
	only       bool // told to have nothing to do with the older (IPV6_V6ONLY)
	mapped     bool // of the newer, bound to ::ffff:127.0.0.1
	// Its name: a port, 0 while it has none, and whether it is at every address of the
	// machine, as one is that was given its port by sending.
	port uint16
	any  bool
	// The last peer port and domain. Even after disconnectx, udp6_connect
	// keeps the PCB in the selected IPv4 or IPv6 domain.
	connected bool
	far       uint16
	farOlder  bool
	tracked   bool // flow tracking has started (see recordOverhead)
	udpQueue
	failed   int64    // what went wrong, to be said once: nobody had the port it is connected to
	reuse    bool     // SO_REUSEADDR
	share    bool     // SO_REUSEPORT
	necpUUID [16]byte // SO_NECP_CLIENTUUID: the NECP client it was given to, or nothing
	// The options that are kept and said back and do nothing more here: SO_BROADCAST,
	// SO_DONTROUTE, SO_KEEPALIVE, SO_NOWAKEFROMSLEEP, IP_TOS, IP_TTL, IPV6_UNICAST_HOPS and
	// IPV6_TCLASS, by level and number.
	kept   map[[2]uint64]uint32
	mcast4 map[ipv4McastKey]bool // joined IPv4 multicast groups (IP_ADD_MEMBERSHIP / IP_DROP_MEMBERSHIP)
	mcast6 map[ipv6McastKey]bool // joined IPv6 multicast groups (IPV6_JOIN_GROUP / IPV6_LEAVE_GROUP)
	// How much it sends at once and how much it holds of what it has not received
	// (SO_SNDBUF, SO_RCVBUF), and how long a receive waits at most (SO_RCVTIMEO; SO_SNDTIMEO
	// is kept too, and nothing waits to send).
	sends, takes uint32
	gives        [2]time.Duration
	// For sockets that send or connect beyond the machine under --network (see udp_outbound.go).
	// distant also retains local mapped peers whose low IPv4 bytes differ from 127.0.0.1.
	host           *outboundDgram
	local, distant []byte
	sent           bool // the host has sent a datagram (see recordOverhead)
	ephemeral      bool // bound to INADDR_ANY / in6addr_any with port 0 (OS-chosen ephemeral port)
	// older is a socket of the newer Internet that was told an option of the older way to be
	// told things beside a datagram (see optionIPv6OldPktInfo): it is of that way from then on.
	older bool
	flow  uint32 // its IPv6 flow label with 1<<31, once chosen (see udpUnreachable)
}

// What one says it holds as it is made, the most either can be set to, and the longest
// datagram there is: as measured.
const (
	eHOSTUNREACH = 65
	eNETUNREACH  = 51
	udpSends     = 9216
	udpTakes     = 786896
	udpMost      = 8 << 20
	udpLongest   = 65507
)

// udpSocket is socket(AF_INET or AF_INET6, SOCK_DGRAM, a protocol). As measured of one who is
// not root: no protocol and UDP's (17) make one; a protocol that is no datagram's is
// EPROTOTYPE, and one there is not EPROTONOSUPPORT. The older domain's ICMP (1) and the newer's
// (58) make one on a Mac, by which ping asks without being root, and stop here.
func (p *Process) udpSocket(six bool, a []uint64) int64 {
	protocol := a[2] & 0xFFFFFFFF
	wrong := []uint64{2, 4, 6, 41, 47, 50, 51, 255}
	if six {
		wrong = []uint64{4, 6, 41, 43, 44, 50, 51, 60, 255}
	}
	switch {
	case protocol == 0 || protocol == 17:
	case protocol == 1 && !six, protocol == 58 && six:
		return p.icmpSocket(six, false, byte(protocol))
	case containsU64(wrong, protocol):
		return -ePROTOTYPE
	default: // every other of some eighty that were asked, among them -1, 256 and 65553
		return -ePROTONOSUPPORT
	}
	if p.full() {
		return -eMFILE
	}
	s := p.m.udpEnd(six, p.uid == 0)
	s.usedBy(p)
	p.nstatOpened(s, nstatUDP)
	const readWrite = 2 // O_RDWR
	return int64(p.newFD(newSocketFD(s, readWrite)))
}

func (m *Machine) udpEnd(six, privileged bool) *socket {
	m.pipes++
	u := &udp{six: six, sends: udpSends, takes: udpTakes, kept: map[[2]uint64]uint32{
		{0, 4}:                            64,         // IP_TTL
		{0, 10}:                           1,          // IP_MULTICAST_TTL
		{levelSocket, optionReceiveLeast}: 1,          // SO_RCVLOWAT
		{levelSocket, optionSendLeast}:    2048,       // SO_SNDLOWAT
		{0, 11}:                           1,          // IP_MULTICAST_LOOP
		{levelSix, 10}:                    1,          // IPV6_MULTICAST_HOPS
		{levelSix, 11}:                    1,          // IPV6_MULTICAST_LOOP
		{levelSix, optionIPv6UseMinMTU}:   0xFFFFFFFF, // IPV6_USE_MIN_MTU (-1)
	}}
	m.udpGeneration += 2
	u.info.Generation = m.udpGeneration
	u.info.Headroom = udpRoomNone
	return &socket{proto: u, pair: &socketPair{id: m.pipes}, privileged: privileged}
}

func (u *udp) close(p *Process, s *socket, _ bool)             { p.udpClosed(s) }
func (*udp) connect(p *Process, f *socketFD, a []uint64) int64 { return p.udpConnect(f.sock, a) }

func (*udp) send(p *Process, f *socketFD, data []byte, flags uint64, written bool) int64 {
	n := p.udpSend(f, data, flags, 0, 0, nil)
	if written && n > 0 {
		f.flags |= flagWritten
	}
	return n
}

func (*udp) sendto(p *Process, f *socketFD, a []uint64) int64 {
	return p.udpSend(f, p.read(a[1], a[2]), a[3], a[4], uint64(uint32(a[5])), nil)
}

func (*udp) sendmsg(p *Process, f *socketFD, h messageHeader, a []uint64) int64 {
	if a[2]&messageSkipFilter != 0 {
		return -ePERM
	}
	var beside []byte
	if h.beside != 0 {
		// sendit copies the destination before the ancillary data.
		if err := streamDestination(p, h.name, h.nameSize); err != 0 {
			return err
		}
		// sockargs reserves space to expand int descriptors to pointers
		// for every MT_CONTROL, including datagram socket options.
		if h.room < besideHeader || h.room > besideHeader+(clusterSize-besideHeader)/2 {
			return -eINVAL
		}
		beside = p.read(h.beside, uint64(h.room))
	}
	return p.udpSend(f, p.readMessage(h), a[2], h.name, uint64(h.nameSize), beside)
}

func (*udp) trySend(p *Process, op *pipeOp) (int64, bool) {
	p.udpStops(op.f.(*socketFD).sock, "a send that waited", nil)
	return -eNOSYS, true
}

func (*udp) recvfrom(p *Process, f *socketFD, a []uint64) int64 { return recvfromWithAddr(p, f, a) }
func (*udp) tryReceive(p *Process, op *pipeOp) (int64, bool) {
	return p.udpTryReceive(op)
}

func (u *udp) shutdown(p *Process, s *socket, a []uint64) int64 {
	switch {
	case u.connected:
		return p.udpShutdown(s, a)
	case uint32(a[1]) > 2: // a way there is not: as measured
		return -eINVAL
	default: // connected to nobody, whichever way: as measured
		return -eNOTCONN
	}
}

func (*udp) getsockopt(p *Process, f *socketFD, a []uint64) int64 {
	said, errno, measured := p.udpOption(f, a)
	if !measured {
		p.udpStops(f.sock, "getsockopt of an option", a)
		return -eNOSYS
	}
	return p.writeDgramOpt(a, said, errno)
}

func (*udp) setsockopt(p *Process, f *socketFD, a []uint64) int64 { return p.udpSetsockopt(f, a) }
func (u *udp) getsockname(p *Process, _ *socket, a []uint64) int64 {
	return p.socketName(a, u.name())
}

func (u *udp) getpeername(p *Process, _ *socket, a []uint64) int64 {
	if !u.connected { // as measured
		return -eNOTCONN
	}
	if u.distant != nil {
		return p.socketName(a, u.distant)
	}
	return p.socketName(a, u.address(u.far, false, u.farOlder))
}

func (u *udp) stat(p *Process, _ *socketFD) []byte { return p.udpStat(u) }

func (u *udp) readThreshold(asked int64) int64 {
	if u.failed != 0 {
		return 0
	}
	low := int64(u.kept[[2]uint64{levelSocket, optionReceiveLeast}])
	return max(low, min(asked, int64(u.takes)))
}

func (u *udp) ready(s *socket, sending bool) bool {
	if sending || s.cantReceive {
		return true
	}
	total, _ := u.queuedBytes()
	return total >= u.readThreshold(1)
}
func (u *udp) polled(s *socket, events uint16) uint16 {
	return dgramSocketPolled(s, events, u.ready(s, false))
}

// XNU sowakeup posts knotes on one sockbuf. Keep the two EV_CLEAR
// generations separate even when both filters are ready.
func (*udp) told(s *socket, filter int16) uint64 {
	return s.told[truth(filter == filterWrite)]
}

func (u *udp) filtered(s *socket, filter int16, asked int64) (int64, bool, int64, bool) {
	if filter != filterRead {
		return int64(u.sends), s.cantSend, 1, true
	}
	total, data := u.queuedBytes()
	metadata := total - data
	return data, s.cantReceive, max(0, u.readThreshold(asked)-metadata), true
}
func (u *udp) preWrite(s *socket) int64 {
	if !u.connected && !s.cantSend && u.failed == 0 {
		return -eDESTADDRREQ
	}
	return 0
}

func containsU64(list []uint64, v uint64) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// udpStops stops the run for what was asked of one and not measured.
func (p *Process) udpStops(s *socket, what string, a []uint64) bool {
	p.unimplemented(what+" of a datagram socket of the Internet (UDP), which was not measured", a)
	return true
}

// address is a port of this machine as a socket of the domain names it: 127.0.0.1 or every
// address in the older, ::1, ::ffff:127.0.0.1 or every address in the newer.
func (u *udp) address(port uint16, any, older bool) []byte {
	if !u.six {
		return tcpName(any, port)
	}
	name := make([]byte, 28)
	name[0], name[1], name[2], name[3] = 28, domainSix, byte(port>>8), byte(port)
	switch {
	case any:
	case older:
		copy(name[18:], []byte{0xFF, 0xFF, 127, 0, 0, 1})
	default:
		name[23] = 1
	}
	return name
}

// name is its own name. As measured: one with no port is at no address; one that got its port
// by sending is at every address; a connected one is at this machine's, by the domain it is
// connected in, and at every address again once it is connected no more.
func (u *udp) name() []byte {
	if u.local != nil {
		return u.local
	}
	if u.port == 0 {
		return u.address(0, true, false)
	}
	return u.address(u.port, u.any, u.mapped)
}

// udpChosen is a port no datagram socket has: the next one up from the last, where a Mac's are
// scattered. Their ports are apart from TCP's, as measured.
func (m *Machine) udpChosen() uint16 {
	for range 65536 - firstChosenPort {
		if m.udpLast++; m.udpLast < firstChosenPort {
			m.udpLast = firstChosenPort
		}
		if len(m.udpPorts[m.udpLast]) == 0 {
			return m.udpLast
		}
	}
	return 0
}

func (m *Machine) udpHold(s *socket, port uint16, any bool) {
	if m.udpPorts == nil {
		m.udpPorts = map[uint16][]*socket{}
	}
	m.udpPorts[port] = append(m.udpPorts[port], s)
	u := s.udpProto()
	u.port, u.any = port, any
	if !any {
		u.info.LastOutIf = 1
	}
}

// udpPlaced gives a socket that has no port one, at every address: what sending and connecting
// do, as measured. One that is to have a port below 1024 is given one as bind gives it, which
// is root's to have and refused (EPERM) any other, as measured in a virtual machine (macOS 27.2).
// It is 0, or the error.
func (p *Process) udpPlaced(s *socket) int64 {
	u := s.udpProto()
	if u.port != 0 {
		return 0
	}
	var port uint16
	switch low := u.kept[[2]uint64{0, 19}] == 2 || u.kept[[2]uint64{levelSix, 14}] == 2; {
	case low && p.uid != 0:
		return -ePERM
	case low:
		port = lowChosen(&p.m.udpLow, func(port uint16) bool { return len(p.m.udpPorts[port]) != 0 })
	default:
		port = p.m.udpChosen()
	}
	if port == 0 {
		return -eADDRNOTAVAIL
	}
	u.info.Anonymous = true
	p.m.udpHold(s, port, true)
	return 0
}

// udpBindable says whether a socket may have a port others have. As measured, with nothing
// told of either: two of one domain never; one of the older and one of the newer told to have
// nothing to do with the older, both; one of the newer at every address holds up one of the
// older that comes after it, and is held up by one of the older at 127.0.0.1, but not by one
// at every address; one of the newer at ::1 and one of the older at 127.0.0.1, both. Told that
// the port may be used again (SO_REUSEPORT), with every one that has it told so too: yes. Told
// that the address may (SO_REUSEADDR): beside one of its domain at another address (every
// one, where this is the machine's, or the other way about) yes, at the same no. Beside one
// that is connected, yes. The rest was
// not measured, and is false with a word of what.
func (m *Machine) udpBindable(s *socket, port uint16, any, mapped bool) (bool, string) {
	u := s.udpProto()
	for _, other := range m.udpPorts[port] {
		o := other.udpProto()
		switch {
		case o.outsidePeer() && !any:
			// An outside source address and a loopback address can
			// share a port. A wildcard bind still conflicts.
		case !o.connected && !o.any && !any:
			// Exclusive loopback binds occupy the same port namespace
			// for IPv4 and mapped IPv4. Native IPv6 is separate.
			if (o.six && !o.mapped) == (u.six && !mapped) && !(o.share && u.share) {
				return false, ""
			}
		case o.mapped || mapped:
			return false, "a port shared with a socket of the newer Internet domain that has an address of the older"
		case o.six != u.six && (o.six && o.only || u.six && u.only): // IPV6_V6ONLY separates the two domains, with or without SO_REUSEADDR/SO_REUSEPORT (measured)
		case o.six != u.six && (u.reuse || u.share || o.reuse || o.share):
			return false, "a port shared between the two Internet domains by sockets told an address or a port may be used again"
		case o.six != u.six && o.six && o.any:
			return false, ""
		case o.six != u.six && o.six && !any: // the newer has ::1, the older comes to 127.0.0.1
		case o.six != u.six && o.six:
			return false, "a port one of the newer Internet domain has at ::1, bound to by one of the older at every address"
		case o.six != u.six && !o.any && any: // the older has 127.0.0.1, the newer comes to every address
			return false, ""
		case o.six != u.six && !o.any: // the older has 127.0.0.1, the newer comes to ::1
		case o.six != u.six && any: // the older has every address, and the newer comes to every one: both, as measured
		case o.six != u.six:
			return false, "a port one of the older Internet domain has at every address, bound to by one of the newer at ::1"
		case u.share && o.share:
		case u.share:
			return false, "a port bound to by a socket told the port may be used again, that one not told so has"
		case u.reuse && o.connected: // beside one that is connected, at whichever address: as measured
		case u.reuse && o.any != any:
		default:
			return false, ""
		}
	}
	return true, ""
}

// udpWhere reads an address given to connect or to send to. Size and family as they are; where
// is toLoop, toAny, toMapped or toElse.
func (p *Process) udpWhere(u *udp, addr, size uint64) (port uint16, where int, family byte) {
	b := p.read(addr, size)
	port, family = uint16(b[2])<<8|uint16(b[3]), b[1]
	if size == 28 {
		// in6_embedscope does not embed a zone for loopback or the
		// unspecified address. Conversion to IPv4 also drops the scope.
		switch at := [16]byte(b[8:24]); {
		case at == [16]byte{15: 1}:
			return port, toLoop, family
		case at == [16]byte{}:
			return port, toAny, family
		case at == [16]byte{10: 0xff, 11: 0xff, 12: 127} && u.kept[u.interfaceKey()] == 1:
			return port, toMapped, family
		case at == [16]byte{10: 0xFF, 11: 0xFF, 12: 127, 15: 1}, at == [16]byte{10: 0xff, 11: 0xff}:
			return port, toMapped, family
		}
		return port, toElse, family
	}
	switch [4]byte(b[4:8]) {
	case [4]byte{127, 0, 0, 1}:
		return port, toLoop, family
	case [4]byte{}:
		return port, toAny, family
	}
	return port, toElse, family
}

// udpBindAddress follows bind and getsockaddr_s in uipc_syscalls.c,
// then udp_bind or udp6_bind. The IPv4 entry point checks family first.
// A dual-stack socket converts a mapped address to sockaddr_in before
// in6_pcbbind checks the IPv6 length and family. See udpbind.c.
func (u *udp) udpBindAddress(p *Process, s *socket, a []uint64) (uint16, int, int64) {
	addr, size := a[1], uint32(a[2])
	if addr == 0 {
		return 0, 0, -eDESTADDRREQ
	}
	if errno := streamDestination(p, addr, size); errno != 0 {
		return 0, 0, errno
	}
	if !u.six {
		switch p.read(addr, 2)[1] {
		case 0, domainInternet, domainSix:
		default:
			return 0, 0, -eAFNOSUPPORT
		}
		if size != 16 || u.port != 0 {
			return 0, 0, -eINVAL
		}
		port, where, _ := p.udpWhere(u, addr, 16)
		return port, where, 0
	}
	if u.port != 0 {
		return 0, 0, -eINVAL
	}
	// getsockaddr_s zeroes sockaddr_storage before copying a short
	// address. In particular a mapped address can omit the scope ID.
	var b [28]byte
	copy(b[:], p.read(addr, min(uint64(size), 28)))
	port := uint16(b[2])<<8 | uint16(b[3])
	ip := [16]byte(b[8:24])
	mapped := [12]byte(ip[:12]) == [12]byte{10: 0xff, 11: 0xff}
	if !mapped || u.only {
		if size != 28 {
			return 0, 0, -eINVAL
		}
		if b[1] != domainSix {
			return 0, 0, -eAFNOSUPPORT
		}
	}
	switch {
	case ip == [16]byte{15: 1}:
		return port, toLoop, 0
	case ip == [16]byte{} && le.Uint32(b[24:]) == 0:
		return port, toAny, 0
	case ip == [16]byte{15: 2}, mapped && u.only:
		return 0, 0, -eADDRNOTAVAIL
	case mapped && [4]byte(ip[12:]) == [4]byte{127, 0, 0, 1}:
		return port, toMapped, 0
	case mapped && [4]byte(ip[12:]) == [4]byte{127, 0, 0, 0}:
		return 0, 0, -eADDRNOTAVAIL
	}
	p.udpStops(s, "bind to an address of the newer Internet domain that was not measured", a)
	return 0, 0, -eNOSYS
}

func (u *udp) bind(p *Process, s *socket, a []uint64) int64 {
	port, where, errno := u.udpBindAddress(p, s, a)
	anonymous := port == 0
	if errno != 0 {
		return errno
	}
	switch {
	case where == toElse:
		return -eADDRNOTAVAIL
	case where != toAny && p.portReserved(port):
		return -eACCES
	case port == 0 && (u.kept[[2]uint64{0, 19}] == 2 || u.kept[[2]uint64{levelSix, 14}] == 2) && p.uid != 0: // a port below 1024 is root's to have: as measured
		return -ePERM
	case port == 0 && (u.kept[[2]uint64{0, 19}] == 2 || u.kept[[2]uint64{levelSix, 14}] == 2):
		if port = lowChosen(&p.m.udpLow, func(port uint16) bool { return len(p.m.udpPorts[port]) != 0 }); port == 0 {
			return -eADDRNOTAVAIL
		}
	case port == 0:
		if port = p.m.udpChosen(); port == 0 {
			return -eADDRNOTAVAIL
		}
		u.ephemeral = where == toAny
	default:
		switch may, unmeasured := p.m.udpBindable(s, port, where == toAny, where == toMapped); {
		case unmeasured != "":
			p.udpStops(s, "bind to "+unmeasured, a)
			return -eNOSYS
		case !may:
			return -eADDRINUSE
		}
	}
	u.info.Anonymous = anonymous
	u.mapped = where == toMapped
	p.m.udpHold(s, port, where == toAny)
	return 0
}

// udpNowhere is a datagram sent, or a socket connected, to an address that is not the
// machine's own. In a run that was given the network it stops, only TCP going there. In one
// that was not the machine is a Mac with no interface but the loopback and answers as one, as
// measured on macOS 27.2 with its addresses taken away (and on 27.2.1 for the newer domain):
// there is no way there, ENETUNREACH of an address of the older domain, also said in the
// newer, and EHOSTUNREACH of one of the newer, those for many too (ff00::/8); the socket is
// left with the port it had or none, and one that was to be connected is not. Stopping, a
// Mac doing more than refuse: a socket that is connected, which is then connected no more, or
// bound to 127.0.0.1, which is connected and fails as it sends; the rest of 127.0.0.0/8; an address with a scope;
// and 224.0.0.0 to 239.255.255.255, which a Mac with no network sends by its loopback.
func (p *Process) udpNowhere(s *socket, addr uint64, what string, stop func(string) (uint16, bool, int64, bool)) (uint16, bool, int64, bool) {
	u := s.udpProto()
	if p.m.cfg.Network {
		return stop("to an address beyond this machine in a way not built for outbound UDP")
	}
	older, errno := p.read(addr+4, 4), int64(-eNETUNREACH)
	if u.six {
		b := p.read(addr, 28)
		switch at := [16]byte(b[8:24]); {
		case le.Uint32(b[24:]) != 0:
			return stop("to an address with a scope that is not this machine's")
		case [12]byte(at[:12]) == [12]byte{10: 0xFF, 11: 0xFF} && u.only:
			return stop("to an address of the older domain by one told to have nothing to do with it")
		case [12]byte(at[:12]) == [12]byte{10: 0xFF, 11: 0xFF}:
			older = at[12:]
		default:
			older, errno = nil, -eHOSTUNREACH
		}
	}
	switch {
	case u.connected, u.port != 0 && !u.any:
		return stop("to an address that is not this machine's, by one that is connected or bound to an address,")
	case older != nil && (older[0] == 127 || older[0] >= 224 && older[0] < 240):
		return stop("to an address of 127.0.0.0/8 that is not 127.0.0.1 or to one for many (a Mac with no network sends these by its loopback)")
	}
	return 0, false, errno, false
}

// udpTo validates a destination and selects the destination port and IP version.
// Keep 127.0.0.0 distinct from 127.0.0.1, including after sockaddr truncation.
func (p *Process) udpTo(s *socket, addr, size uint64, what string, extended bool) (port uint16, older bool, errno int64, to127Zero bool) {
	u := s.udpProto()
	stop := func(of string) (uint16, bool, int64, bool) {
		p.udpStops(s, what+" "+of, []uint64{addr, size})
		return 0, false, -eNOSYS, false
	}
	connect := what == "connect"
	bound := u.port != 0 && !u.any
	if !u.six {
		// udp_output skips in_pcbladdr when the source address is
		// already selected. It then uses the port and address directly,
		// even for a wrong length, wrong family or zero port (udpdest.c).
		direct := !connect && bound
		if direct && size < 8 {
			var dst [8]byte
			copy(dst[:], p.read(addr, size))
			// getsockaddr_s zero-fills missing address bytes. A bound
			// source skips in_pcbladdr even when the port is zero.
			if [4]byte(dst[4:]) == [4]byte{} {
				return 0, false, -eHOSTUNREACH, false
			}
			if [4]byte(dst[4:]) == [4]byte{127} && u.kept[u.interfaceKey()] == 1 {
				return uint16(dst[2])<<8 | uint16(dst[3]), true, 0, true
			}
			return stop("with a truncated IPv4 destination outside the measured loopback cases")
		}
		if !direct && size != 16 {
			return 0, false, -eINVAL, false
		}
		port, where, family := p.udpWhere(u, addr, 8)
		switch {
		case !direct && family != domainInternet && !(family == 0 && (!connect || extended)):
			return 0, false, -eAFNOSUPPORT, false
		case !direct && port == 0:
			return 0, false, -eADDRNOTAVAIL, false
		case where == toElse:
			return p.udpNowhere(s, addr, what, stop)
		case where == toAny && !connect:
			// A datagram to no address has no way there and nobody hears it,
			// and the socket has a port for having tried (udpany.c).
			p.udpPlaced(s)
			return 0, false, -eHOSTUNREACH, false
		}
		return port, true, 0, false
	}

	// udp6_connect converts mapped destinations before checking sockaddr
	// size or family. udp6_send checks both before handing off to IPv4.
	var b [28]byte
	copy(b[:], p.read(addr, min(size, 28)))
	port = uint16(b[2])<<8 | uint16(b[3])
	ip := [16]byte(b[8:24])
	mapped := [12]byte(ip[:12]) == [12]byte{10: 0xff, 11: 0xff}
	// An existing IPv4 PCB accepts only mapped addresses. For UDP
	// reconnects an unspecified destination is converted to ::ffff:0:0
	// even when the supplied sockaddr was shorter than sockaddr_in6.
	if connect && !u.only && (u.mapped || u.farOlder) && !mapped {
		if ip != [16]byte{} {
			return 0, false, -eINVAL, false
		}
		mapped = true
	}
	converted := connect && mapped && !u.only
	if !converted {
		if size != 28 {
			return 0, false, -eINVAL, false
		}
		if b[1] != domainSix {
			return 0, false, -eAFNOSUPPORT, false
		}
	}
	if converted && (bound && !u.mapped || u.far != 0 && !u.farOlder) {
		return 0, false, -eINVAL, false
	}
	if port == 0 && !(mapped && !connect && bound && u.mapped) {
		return 0, false, -eADDRNOTAVAIL, false
	}
	var where int
	if converted {
		switch [4]byte(ip[12:]) {
		case [4]byte{}, [4]byte{127, 0, 0, 1}:
			where = toMapped
		case [4]byte{127}:
			if u.kept[u.interfaceKey()] != 1 {
				return stop("to 127.0.0.0 without a loopback interface binding")
			}
			where = toMapped
		default:
			if size != 28 {
				return stop("with a nonstandard length and a mapped destination outside loopback")
			}
			where = toElse
		}
	} else {
		_, where, _ = p.udpWhere(u, addr, size)
	}
	switch {
	case where == toElse:
		return p.udpNowhere(s, addr, what, stop)
	case where == toAny && !connect:
		return 0, false, -eHOSTUNREACH, false
	case where == toMapped && u.only && connect && !bound:
		// On an unbound V6ONLY socket, udpdest.c measures a failed connect
		// but successful delivery to IPv4 via sendto.
		return 0, false, -eHOSTUNREACH, false
	case !connect && bound && u.mapped && where != toMapped:
		return 0, false, -eHOSTUNREACH, false
	case !connect && bound && !u.mapped && where == toMapped:
		return 0, false, -eADDRNOTAVAIL, false
	case !connect && where == toMapped && [4]byte(ip[12:]) == [4]byte{}:
		// udp_output allocates a port before failing the send to 0.0.0.0.
		if err := p.udpPlaced(s); err != 0 {
			return 0, false, err, false
		}
		return 0, false, -eHOSTUNREACH, false
	}
	to127Zero = where == toMapped && [4]byte(ip[12:]) == [4]byte{127}
	if to127Zero && u.only {
		return stop("to mapped 127.0.0.0 with IPV6_V6ONLY")
	}
	return port, where == toMapped, 0, to127Zero
}

// udp_disconnect and udp6_disconnect release the local address even if
// explicitly bound. Keep the port, queued datagrams and pending errors.
func (u *udp) disconnect() int64 {
	if u.host != nil {
		u.host.receiveHost(true)
	}
	if u.outsidePeer() && u.host != nil {
		var err error
		ctl := u.host.control(func(fd int) { err = hostUDPDisconnect(fd) })
		if errno := u.host.hostErr(ctl, err); errno != 0 {
			// Linux can have disconnected but failed to rebind.
			// Keep the guest association on failure and reopen
			// its transport on the next send.
			u.host.close()
			u.host = nil
			return errno
		}
	}
	u.connected, u.any, u.mapped = false, true, false
	u.local, u.distant = nil, nil
	u.info.LastOutIf = 0
	return 0
}

// udpConnect is connect: from then on it sends to that port and takes only what comes from
// it. As measured: it may be connected again, elsewhere; an address of no family ends the
// connection (except for IPv4-mapped IPv6 above); the port 0 is EADDRNOTAVAIL; no address
// (0.0.0.0, ::) is this machine's.
func (p *Process) udpConnect(s *socket, a []uint64) int64 {
	return p.udpConnectAddress(s, a, false)
}

func (p *Process) udpConnectAddress(s *socket, a []uint64, extended bool) int64 {
	u := s.udpProto()
	want := uint64(16)
	if u.six {
		want = 28
	}
	size := uint32(a[2])
	if err := connectAddress(p, a[1], size); err != 0 {
		return err
	}
	if s.restrictions&restrictOut != 0 { // soconnectlock, before the association goes: as measured
		return -ePERM
	}
	// soconnectlocked releases the previous association after copyin
	// succeeds but before the protocol validates the new destination.
	if u.connected {
		if errno := u.disconnect(); errno != 0 {
			return errno
		}
	} else if u.host != nil {
		u.host.receiveHost(true)
	}
	if p.m.cfg.Network && uint64(size) == want {
		_, where, family := p.udpWhere(u, a[1], want)
		if where == toElse && (!u.six && family == domainInternet || u.six && family == domainSix) {
			return p.udpOutboundConnect(s, a[1], want)
		}
	}
	port, older, errno, to127Zero := p.udpTo(s, a[1], uint64(size), "connect", extended)
	if errno != 0 {
		return errno
	}
	if errno := p.udpPlaced(s); errno != 0 {
		return errno
	}
	// One at every address is at this machine's from then on, by the domain it is connected
	// in, for who may have its port too. And what had gone wrong before is said now, once,
	// connected though it is: as measured.
	if u.any {
		// in6_pcbladdr returns the route's interface. udp_connect
		// passes NULL for the IPv4 outif, also for mapped peers.
		// limit(diverge): Before the first send ::1 always reports lo0 here. A Mac sometimes returned no interface.
		u.info.FromAny, u.info.LastOutIf = true, uint32(truth(!older))
		u.any, u.mapped = false, u.six && older
	}
	u.local = nil
	if to127Zero {
		u.distant = u.address(port, false, true)
		u.distant[23] = 0
	} else if u.only && older {
		// An explicitly bound V6ONLY socket keeps the literal mapped
		// peer, including ::ffff:0.0.0.0. udp6_output rejects both.
		u.distant = u.address(port, false, true)
		copy(u.distant[20:24], p.read(a[1]+20, 4))
	}
	failed := u.failed
	u.connected, u.far, u.farOlder, u.failed = true, port, older, 0
	// udp_connect and udp6_connect call soisconnected even on a
	// reconnect. The caller wakes both socket buffers (udpasync.c).
	s.wakeIO(p, true, true)
	p.socketChanged(s)
	return -failed
}

// udpSend is a send, to the address given or to whom the socket is connected. As measured: one
// connected to nobody and given no address is EDESTADDRREQ, and a connected one given an
// address EISCONN; more than SO_SNDBUF, or than 65507 bytes on IPv4, is EMSGSIZE; a
// socket with no port is given one; and in that order, that it sends no more and what went
// wrong before being said first. A datagram to a port nobody has is sent all the same, and
// a connected socket finds at its next send or receive that it was refused (ECONNREFUSED),
// once.
func (p *Process) udpSend(f *socketFD, data []byte, flags, addr, size uint64, beside []byte) (result int64) {
	s, u := f.sock, f.sock.udpProto()
	if flags&messageSkipFilter != 0 {
		return -ePERM
	}
	size = uint64(uint32(size))
	if err := streamDestination(p, addr, uint32(size)); err != 0 {
		return err
	}
	s.usedBy(p)
	switch {
	case flags&messageOOB != 0:
		return -eOPNOTSUPP
	case s.cantSend:
		return p.brokenPipe(f, flags&messageNoSignal != 0)
	case u.failed != 0: // what the last one came to is said, and this one is not sent
		errno := u.failed
		u.failed = 0
		p.socketChanged(s)
		return -errno
	case addr == 0 && !u.connected:
		return -eDESTADDRREQ
	case len(data) > int(u.sends) || (!u.six || u.connected && u.farOlder) && len(data) > udpLongest:
		return -eMSGSIZE
	}
	// udp6_send checks the name before choosing udp_output or
	// udp6_output. The latter parses controls before checking the
	// destination port or an existing connection (udpcontrol.c).
	older := !u.six || u.farOlder
	if u.six && addr != 0 {
		if size != 28 {
			return -eINVAL
		}
		b := p.read(addr, 28)
		if b[1] != domainSix {
			return -eAFNOSUPPORT
		}
		older = [12]byte(b[8:20]) == [12]byte{10: 0xff, 11: 0xff}
	}
	service, hops, errno := p.udpPacketOptions(s, older, beside)
	if errno != 0 {
		return errno
	}
	switch {
	case addr != 0 && u.connected:
		if !older && be16(p.read(addr+2, 2)) == 0 {
			return -eADDRNOTAVAIL
		}
		return -eISCONN
	case u.connected && u.only && u.farOlder:
		// A socket explicitly bound at ::1 can connect to a mapped
		// address even with IPV6_V6ONLY, but cannot send (udpdest.c).
		return -eINVAL
	}
	if addr != 0 && !u.connected {
		if n, is := p.udpSendGroup(f, data, addr, size, beside); is {
			return n
		}
	}
	if addr == 0 && u.outsidePeer() {
		if len(beside) != 0 || flags&4 != 0 {
			p.udpStops(s, "outbound UDP with ancillary data or MSG_DONTROUTE", nil)
			return -eNOSYS
		}
		return p.udpOutboundSend(s, data, 0, 0)
	}
	if addr != 0 && p.m.cfg.Network {
		want := uint64(16)
		if u.six {
			want = 28
		}
		if size == want {
			_, where, family := p.udpWhere(u, addr, size)
			if where == toElse && (!u.six && family == domainInternet || u.six && family == domainSix) {
				if len(beside) != 0 || flags&4 != 0 {
					p.udpStops(s, "outbound UDP with ancillary data or MSG_DONTROUTE", nil)
					return -eNOSYS
				}
				return p.udpOutboundSend(s, data, addr, size)
			}
		}
	}
	port := u.far
	to127Zero := u.connected && u.six && len(u.distant) == 28 && [4]byte(u.distant[20:24]) == [4]byte{127}
	if addr != 0 {
		if port, older, errno, to127Zero = p.udpTo(s, addr, size, "a send", false); errno != 0 {
			return errno
		}
	}
	if errno := p.udpPlaced(s); errno != 0 {
		return errno
	}
	if older && len(data) > udpLongest {
		return -eMSGSIZE
	}
	// The unicast send below is on lo0 even when a connected
	// socket receives ECONNREFUSED for it afterwards.
	defer func() {
		if result >= 0 {
			if !older {
				u.info.Headroom = udpRoomIPv6
			} else if u.info.LastOutIf != 1 {
				u.info.Headroom = udpRoomIPv4
			}
			u.info.LastOutIf = 1
		}
	}()
	// udp6_output accepts a zero UDP length for jumbograms. They
	// never reached the loopback receiver in udpflags.c.
	if !older && len(data) > 65535-8 {
		p.m.nstatDatagram(s, nil, len(data))
		return int64(len(data))
	}
	u.tracked = true
	var to []*socket
	held := p.m.udpPorts[port]
	localPort := false
	if to127Zero {
		// Scoped sends to 127.0.0.0 do not reach 127.0.0.1. The
		// connected case also leaves SO_ERROR clear (udpdest.c).
		for _, r := range held {
			if r.udpProto().any {
				p.udpStops(s, "a send to 127.0.0.0 with a wildcard receiver", nil)
				return -eNOSYS
			}
		}
		p.m.nstatDatagram(s, nil, len(data))
		return int64(len(data))
	}
	for _, r := range held {
		o := r.udpProto()
		if o.outsidePeer() {
			continue
		}
		localPort = true
		takes := !o.six && older || o.six && older && (o.mapped || o.any && !o.only) || o.six && !older && !o.mapped
		if o.six && !o.only && !o.connected && o.far != 0 {
			// disconnectx releases the local address but not the PCB's
			// selected family. Sending to either family remains possible.
			takes = o.farOlder == older
		}
		if takes && (!o.connected || o.distant == nil && o.far == u.port && o.farOlder == older) {
			to = append(to, r)
		}
	}
	switch {
	case len(to) > 1:
		p.udpStops(s, "a datagram to a port more than one socket has: which of them it goes to", nil)
		return -eNOSYS
	case len(to) == 0 && localPort && u.connected:
		p.udpStops(s, "a datagram from a connected socket to a port whose socket does not take it", nil)
		return -eNOSYS
	case len(to) == 0 && u.connected:
		p.m.nstatDatagram(s, nil, len(data))
		p.udpUnreachable(u, data, port, older)
		u.failed = eCONNREFUSED
		// limit(unmeasured): XNU udp_notify wakes both buffers for ICMP errors. The kernel sender is inferred from loopback input, measured only for delivered datagrams.
		s.networkWake(p.m, true, true)
		p.socketChanged(s)
		return int64(len(data))
	case len(to) == 0:
		p.m.nstatDatagram(s, nil, len(data))
		p.udpUnreachable(u, data, port, older)
		return int64(len(data))
	}
	r := to[0]
	ru := r.udpProto()
	if r.cantReceive {
		p.m.nstatDatagram(s, r, len(data))
		return int64(len(data))
	}
	var destination []byte
	if older && ru.six {
		destination = []byte{127, 0, 0, 1}
	}
	stamp, contStamp, rest := p.m.udpBesideTo(ru, service, hops, destination)
	p.m.nstatDatagram(s, r, len(data))
	packet := udpDatagram{
		headroom: u.info.Headroom, overhead: ru.recordOverhead(p.m), data: data, port: u.port,
		older: older, stamp: stamp, contStamp: contStamp, beside: rest,
	}
	if !p.udpDeliver(s, r, packet) {
		return -eNOSYS
	}
	return int64(len(data))
}

// udpDeliver returns false only when the admission decision is unknown.
// A full socket loses this copy. The send and other deliveries continue.
func (p *Process) udpDeliver(s, r *socket, packet udpDatagram) bool {
	u := r.udpProto()
	if fits, known := u.packetFits(p.m, packet); !known {
		p.udpStops(s, "a receive queue needing an unknown UDP mbuf charge", nil)
		return false
	} else if !fits {
		return true
	}
	packet.data = append([]byte(nil), packet.data...)
	u.enqueuePacket(packet)
	p.m.socketAsked(p, r)
	// udp_input wakes on every successful append, even below SO_RCVLOWAT.
	// The network stack delivers SIGIO with zero PID and UID.
	// limit(unmeasured): UDP multicast uses the same kernel SIGIO sender as unicast, per XNU udp_append and udp6_append.
	r.networkWake(p.m, true, false)
	p.socketChanged(r)
	return true
}

// udp6_send passes mapped datagrams to IPv4. ip_tos_from_control
// uses the low byte of the first int of either kind. ip6_setpktopts
// applies each IPv6 option in turn. See udpcontrol.c.
func (p *Process) udpPacketOptions(s *socket, older bool, control []byte) (service, hops uint32, errno int64) {
	u := s.udpProto()
	service, hops = u.service(), u.hops()
	if older && u.six {
		// Mapped packets use the IPv4 TTL, even if a later
		// IPV6_UNICAST_HOPS changed only the IPv6 hop count.
		service, hops = 0, u.kept[[2]uint64{0, 4}]
	}
	// M_FIRST_CMSGHDR requires padding after the first header.
	// M_NXT_CMSGHDR and is_cmsg_valid only require the next
	// header and its value, even at an unaligned end.
	if len(control) >= besideHeader && align(uint64(le.Uint32(control)), 4) > uint64(len(control)) {
		return service, hops, 0
	}
	haveTOS := false
	for len(control) >= besideHeader {
		size := uint64(le.Uint32(control))
		if size < besideHeader || size > uint64(len(control)) {
			break
		}
		level, kind := le.Uint32(control[4:]), le.Uint32(control[8:])
		value := control[besideHeader:size]
		control = control[min(align(size, 4), uint64(len(control))):]
		tos := level == 0 && kind == 3 || level == levelSix && kind == 36
		hop := level == levelSix && (kind == optionIPv6OldHopLimit || kind == 47)
		switch {
		case !tos && !hop && !((level == 0 || level == levelSix) && kind == 99):
			p.udpStops(s, "sendmsg with an unmeasured control message", []uint64{uint64(level), uint64(kind), size})
			return 0, 0, -eNOSYS
		case older:
			if !haveTOS && tos && len(value) == 4 {
				service, haveTOS = uint32(value[0]), true
			}
		case level != levelSix:
		case kind == 99:
			return 0, 0, -eNOPROTOOPT
		case len(value) != 4:
			return 0, 0, -eINVAL
		default:
			v := int32(le.Uint32(value))
			if v < -1 || v > 255 {
				return 0, 0, -eINVAL
			}
			if hop {
				hops = u.hops()
				if v >= 0 {
					hops = uint32(v)
				}
			} else {
				service = uint32(max(v, 0))
			}
		}
	}
	return service, hops, 0
}

// service is the kind of service (IP_TOS) or class (IPV6_TCLASS) the socket sends with, and hops
// how far what it sends may go (IP_TTL, IPV6_UNICAST_HOPS).
func (u *udp) service() uint32 {
	if u.six {
		return u.kept[[2]uint64{levelSix, 36}]
	}
	return u.kept[[2]uint64{0, 3}]
}

func (u *udp) hops() uint32 {
	switch {
	case !u.six:
		return u.kept[[2]uint64{0, 4}]
	case u.keptOpt(levelSix, 4) && u.kept[[2]uint64{levelSix, 4}] != 0xFFFFFFFF:
		return u.kept[[2]uint64{levelSix, 4}]
	}
	return 64
}

// receive is a receive: of the datagram that waits first, as much of it as there is room
// for, and the rest of it is lost. As measured: a look (MSG_PEEK) leaves it; a recvmsg is told
// when it was cut short (MSG_TRUNC); one of no length is received as 0; with room for nothing
// and nothing waiting it is 0; a socket that does not wait, or a receive told not to
// (MSG_DONTWAIT), is EAGAIN with nothing there, and one that waits no longer than it was told
// (SO_RCVTIMEO) too.
func (u *udp) receive(p *Process, f *socketFD, op *pipeOp) int64 {
	s := f.sock
	s.usedBy(p)
	for _, part := range op.into {
		op.room += part.size
	}
	if op.flags&messageOOB != 0 {
		return -eOPNOTSUPP
	}
	if r, ok := p.udpTryReceive(op); ok {
		return r
	}
	if f.flags&flagNonblock != 0 || op.flags&(messageDontWait|messageNBIO) != 0 {
		return -eAGAIN
	}
	waiter := p.current
	waiter.pipeOp = op
	if gives := u.gives[1]; gives != 0 {
		op.timed = waiter
		p.wait(waitPipe, s.pair.id, p.m.clock.now().Add(gives), result{})
		waiter.expired = func() result {
			waiter.pipeOp = nil
			return result{x0: eAGAIN, carry: true}
		}
		return 0
	}
	p.wait(waitPipe, s.pair.id, time.Time{}, result{})
	return 0
}

func (p *Process) udpTryReceive(op *pipeOp) (int64, bool) {
	s := op.f.(*socketFD).sock
	u := s.udpProto()
	// A fast reader can reach the end of a host batch before the next
	// readiness event. SO_ERROR is already visible, but soreceive
	// gives the reader queued datagrams first.
	if len(u.waiting) == 0 && u.failed != 0 && u.host != nil && u.host.more {
		defer p.m.holdSocketChanges()()
		u.host.receiveHost(false)
	}
	if len(u.waiting) == 0 {
		if u.failed != 0 {
			errno := u.failed
			if op.flags&messagePeek == 0 {
				u.failed = 0
				p.socketChanged(s)
			}
			return -errno, true
		}
		if s.cantReceive || op.room == 0 {
			if op.address != 0 && op.length != 0 && op.message == 0 {
				p.write(op.length, le32(0))
			}
			return p.received(op), true
		}
		return 0, false
	}
	d := u.waiting[0]
	n := min(uint64(len(d.data)), op.room)
	p.put(op, d.data[:n])
	op.done = int64(n)
	if op.flags&messagePeek == 0 {
		u.removePacket(p.m)
		p.socketChanged(s)
	}
	from := d.from
	if from == nil {
		from = u.address(d.port, false, d.older)
		if u.six && u.mapped { // one bound or connected by the older domain is told in the older's way: as measured
			from = tcpName(false, d.port)
		}
	}
	switch {
	case op.message != 0 || op.list != nil:
		var h messageHeader
		if op.message != 0 {
			h = p.messageHeader(op.message)
		}
		marks := uint32(op.flags)
		if op.list != nil || h.beside != 0 && h.room != 0 {
			beside := append([]byte(nil), d.stamp...)
			beside = append(beside, d.contStamp...)
			beside = append(beside, d.beside...)
			if op.list != nil {
				op.list.from, op.beside = from, beside
				return op.done, true
			}
			fits := min(len(beside), int(h.room))
			p.write(h.beside, beside[:fits])
			p.write(op.message+40, le32(uint32(fits)))
			if fits < len(beside) {
				marks |= 0x20
			}
		}
		if h.name != 0 {
			p.write(h.name, from[:min(len(from), int(h.nameSize))])
			p.write(op.message+8, le32(uint32(len(from))))
		}
		if n < uint64(len(d.data)) {
			marks |= 0x10 // MSG_TRUNC
		}
		p.write(op.message+44, le32(marks))
	case op.address != 0 && op.length != 0 && p.u32(op.length) != 0: // with room for none of it, not even how long it is is said
		p.write(op.address, from[:min(uint64(len(from)), uint64(p.u32(op.length)))])
		p.write(op.length, le32(uint32(len(from))))
	}
	return op.done, true
}

// XNU ip_savecontrol and ip6_savecontrol keep the destination for
// flow tracking even when copyout hides it. sbappendaddr creates
// the flow after saving control data on the first unconnected receive.
// limit(unmeasured): On kernels without net.soflow and without a content filter, XNU 7195 keeps only requested destination messages. An unavailable kernel uses the measured macOS behavior.
func (u *udp) recordOverhead(m *Machine) int {
	tracked := u.tracked || u.connected || u.sent
	u.tracked = true
	address, destination := 16, 16 // sockaddr_in and IP_RECVDSTADDR
	requested := u.kept[[2]uint64{0, 7}] != 0
	if u.six {
		address, destination = 28, 32 // sockaddr_in6 and IPV6_PKTINFO
		requested = u.kept[[2]uint64{levelSix, 61}] != 0
		if u.mapped {
			address = 16
		}
	}
	if tracked && !requested && !m.localMbufs().withoutFlows {
		return address + destination
	}
	return address
}

func (u *udp) ioctl(p *Process, f *socketFD, a []uint64) int64 {
	switch uint32(a[1]) {
	case ioctlAvailable:
		n, _ := u.queuedBytes()
		p.write(a[2], le32(uint32(n)))
		return 0
	case ioctlNonblocking:
		f.setNonblock(p, a[2])
		return 0
	case ioctlDeviceKind, ioctlGetTerm, ioctlGetSize:
		return -eNXIO
	case 0x20006601, 0x20006602: // FIOCLEX, FIONCLEX: whether it is closed when a program is run, as fcntl then says
		if p.cloexec[a[0]] = true; uint32(a[1]) == 0x20006602 {
			delete(p.cloexec, a[0])
		}
		return 0
	case 0x40047307: // SIOCATMARK: it is not at a mark
		p.write(a[2], le32(0))
		return 0
	case 0:
		return -eNXIO
	case 0xc0407398: // SIOCGCONNINFO (struct so_cinforeq64)
		return p.udpConnInfo(u, a[2])
	}
	if answer, ok := p.interfaceIoctl(u.six, uint32(a[1]), a[2]); ok {
		return answer
	}
	p.udpStops(f.sock, "an ioctl", a)
	return -eNOSYS
}

// udpStat is the struct stat64, as measured: a socket read and written by all, with blocks of
// what it sends.
func (p *Process) udpStat(u *udp) []byte {
	b := make([]byte, 144)
	le.PutUint16(b[4:], 0o140666)
	le.PutUint32(b[16:], p.uid)
	le.PutUint32(b[20:], p.gid)
	le.PutUint32(b[112:], u.sends)
	return b
}

// udpKept are the options that are kept and said back as what they are when set (the
// option's own number, for those of the socket's level) and do nothing more here.
func udpKept(u *udp, level, option uint64) bool {
	switch {
	case level == levelSocket:
		return option == 0x20 || option == 0x10 || option == optionAlive || option == optionStamp || option == optionNoWakeFromSleep || option == optionNoAPNFallback || option == optionStampContinuous // SO_BROADCAST, SO_DONTROUTE, SO_KEEPALIVE, SO_TIMESTAMP, SO_NOWAKEFROMSLEEP, SO_NOAPNFALLBK, SO_TIMESTAMP_CONTINUOUS
	case level == 0:
		return !u.six && (option == 3 || option == 4 || option == 7 || option == 9 || option == 10 || option == 11 || option == 20 || option == 24 || option == 26 || option == 27 || option == 28 || option == 19) // IP_TOS, IP_TTL, IP_RECVDSTADDR, IP_MULTICAST_IF, IP_MULTICAST_TTL, IP_MULTICAST_LOOP, IP_RECVIF, IP_RECVTTL, IP_RECVPKTINFO, IP_RECVTOS, IP_DONTFRAG, IP_PORTRANGE
	case level == levelSix:
		return u.six && (option == 4 || option == 9 || option == 10 || option == 11 || option == 36 || option == 35 || option == 37 || option == optionIPv6UseMinMTU || option == 62 || option == 61 || option == 14) // IPV6_UNICAST_HOPS, IPV6_MULTICAST_IF, IPV6_MULTICAST_HOPS, IPV6_MULTICAST_LOOP, IPV6_TCLASS, IPV6_RECVTCLASS, IPV6_RECVHOPLIMIT, IPV6_USE_MIN_MTU, IPV6_DONTFRAG, IPV6_RECVPKTINFO, IPV6_PORTRANGE
	}
	return false
}

// keptOpt says an option that is kept was set.
func (u *udp) keptOpt(level, option uint64) bool {
	_, ok := u.kept[[2]uint64{level, option}]
	return ok
}

const (
	optionStamp              = 0x400      // SO_TIMESTAMP: when a datagram came is told beside it
	optionTrafficClass       = 0x1086     // SO_TRAFFIC_CLASS
	optionRecvAnyIf          = 0x1104     // SO_RECV_ANYIF
	optionRandomPort         = 0x1082     // SO_RANDOMPORT
	optionDelegated          = 0x1107     // SO_DELEGATED
	optionDelegatedUUID      = 0x1108     // SO_DELEGATED_UUID
	optionNecpClientUUID     = 0x1111     // SO_NECP_CLIENTUUID
	optionNecpListenUUID     = 0x1120     // SO_NECP_LISTENUUID
	optionNoWakeFromSleep    = 0x10000    // SO_NOWAKEFROMSLEEP
	optionNoAPNFallback      = 0x20000    // SO_NOAPNFALLBK: kept as SO_NOWAKEFROMSLEEP is (measured on macOS 27.2 of UDP)
	optionStampContinuous    = 0x40000    // SO_TIMESTAMP_CONTINUOUS
	optionIPMulticastIf      = 9          // IP_MULTICAST_IF
	optionIPMulticastTTL     = 10         // IP_MULTICAST_TTL
	optionIPMulticastLoop    = 11         // IP_MULTICAST_LOOP
	optionIPAddMembership    = 12         // IP_ADD_MEMBERSHIP
	optionIPDropMembership   = 13         // IP_DROP_MEMBERSHIP
	optionIPMulticastIfIndex = 66         // IP_MULTICAST_IFINDEX
	optionGroupJoin          = 80         // MCAST_JOIN_GROUP
	optionGroupLeave         = 81         // MCAST_LEAVE_GROUP
	loopbackOlder            = 0x0100007F // 127.0.0.1 as IP_MULTICAST_IF keeps it
	optionIPv6MulticastIf    = 9          // IPV6_MULTICAST_IF
	optionIPv6MulticastHop   = 10         // IPV6_MULTICAST_HOPS
	optionIPv6MulticastLp    = 11         // IPV6_MULTICAST_LOOP
	optionIPv6JoinGroup      = 12         // IPV6_JOIN_GROUP
	optionIPv6LeaveGroup     = 13         // IPV6_LEAVE_GROUP
	optionIPv6BoundIf        = 125        // IPV6_BOUND_IF
)

// udpBeside is what comes beside a datagram for a recvmsg, by what the socket it comes to has
// asked for, as measured: when it came (SO_TIMESTAMP: a timeval, at the socket's level, of the
// kind 2; SO_TIMESTAMP_CONTINUOUS: uint64 Mach continuous ticks, at the socket's level, of the
// kind 7), where it was sent to (IP_RECVDSTADDR: four-byte IPv4 address, of the kind 7;
// IP_RECVIF: 20-byte sockaddr_dl for lo0, of the kind 20; IP_RECVPKTINFO: an interface's
// number, no address and where it was sent, of the kind 26; IPV6_RECVPKTINFO: an address and an
// interface's number, of the kind 46; IPV6_RECVHOPLIMIT: four-byte hop limit, of the kind 47),
// and its kind of service (IP_RECVTOS: one byte, of the kind 27) or its class (IPV6_RECVTCLASS:
// four bytes, of the kind 36), each headed by its length, level and kind and begun at a multiple
// of four. Service is what the sender's socket was told (IP_TOS, IPV6_TCLASS) or what was beside
// the send.
func (m *Machine) udpBeside(u *udp, service, hops uint32) (stamp, contStamp, rest []byte) {
	return m.udpBesideTo(u, service, hops, nil)
}

// A destination other than native loopback can be a multicast group
// or the four-byte IPv4 destination received by an IPv6 socket.
func (m *Machine) udpBesideTo(u *udp, service, hops uint32, destination []byte) (stamp, contStamp, rest []byte) {
	var out []byte
	sentTo := func() []byte { // where a datagram of the older Internet was sent
		switch {
		case destination != nil:
			return destination
		case len(u.local) >= 8 && ([4]byte(u.local[4:8]) != [4]byte{}):
			return u.local[4:8]
		}
		return []byte{127, 0, 0, 1}
	}
	add := func(level, kind uint32, data []byte) {
		out = append(out, le32(uint32(besideHeader+len(data)), level, kind)...)
		out = append(out, data...)
		for len(out)%4 != 0 {
			out = append(out, 0)
		}
	}
	if u.kept[[2]uint64{levelSocket, optionStamp}] != 0 {
		now := m.clock.wall()
		add(levelSocket, 2, le64(uint64(now.Unix()), uint64(now.Nanosecond()/1000)))
		stamp, out = out, nil
	}
	if u.kept[[2]uint64{levelSocket, optionStampContinuous}] != 0 {
		add(levelSocket, 7, le64(m.clock.ticks()))
		contStamp, out = out, nil
	}
	if !u.six && u.kept[[2]uint64{0, 7}] != 0 { // IP_RECVDSTADDR: destination IPv4 address
		add(0, 7, sentTo())
	}
	if !u.six && u.kept[[2]uint64{0, 20}] != 0 { // IP_RECVIF: 20-byte struct sockaddr_dl for lo0
		sdl := make([]byte, 20)
		sdl[0], sdl[1], sdl[2], sdl[4], sdl[5] = 20, 18, 1, 24, 3 // len=20, AF_LINK, index=1, IFT_LOOP, nlen=3
		copy(sdl[8:], "lo0")
		add(0, 20, sdl)
	}
	if !u.six && u.kept[[2]uint64{0, 24}] != 0 { // IP_RECVTTL: one-byte TTL
		add(0, 24, []byte{byte(hops)})
	}
	if !u.six && u.kept[[2]uint64{0, 26}] != 0 {
		// IP_RECVPKTINFO: the interface it came by, the loopback's, no address of its own, and
		// where it was sent, of the kind 26 and after the hops, as measured
		// (tests/kernel/sockets/pktinfo.c). To a group it is as the source has it, the same
		// place IP_RECVDSTADDR says.
		add(0, 26, append(le32(1, 0), sentTo()...))
	}
	// For an IPv4 packet ip6_savecontrol emits TCLASS before PKTINFO
	// and returns without emitting an IPv6 hop limit.
	mapped := u.six && len(destination) == 4
	if mapped && u.kept[[2]uint64{levelSix, 35}] != 0 {
		add(levelSix, 36, le32(service))
	}
	if u.six && u.kept[[2]uint64{levelSix, 61}] != 0 {
		kind := uint32(46)
		if u.older { // asked the older way, and told the older way (see optionIPv6OldPktInfo)
			kind = optionIPv6OldPktInfo
		}
		to := append(make([]byte, 15), 1)
		switch {
		case mapped:
			to[10], to[11] = 0xff, 0xff
			copy(to[12:], destination)
		case destination != nil:
			to = destination
		}
		add(levelSix, kind, append(append([]byte(nil), to...), le32(1)...))
	}
	if mapped {
		return stamp, contStamp, out
	}
	if u.six && u.kept[[2]uint64{levelSix, 37}] != 0 {
		kind := uint32(47) // IPV6_HOPLIMIT
		if u.older {
			kind = optionIPv6OldHopLimit
		}
		add(levelSix, kind, le32(hops))
	}
	if !u.six && u.kept[[2]uint64{0, 27}] != 0 {
		add(0, 27, []byte{byte(service)})
	}
	if u.six && u.kept[[2]uint64{levelSix, 35}] != 0 {
		add(levelSix, 36, le32(service))
	}
	return stamp, contStamp, out
}

// udpOption is getsockopt, as measured; measured says the option is one of those.
func (p *Process) udpOption(f *socketFD, a []uint64) (said []byte, errno int64, measured bool) {
	u := f.sock.udpProto()
	flag := func(on bool) []byte { return le32(uint32(a[2]) * uint32(truth(on))) }
	switch {
	case a[1] == levelSix && !u.six: // as udpKeeps
		return nil, -eINVAL, true
	case a[1] == levelSocket:
		switch a[2] {
		case optionType:
			return le32(socketDatagram), 0, true
		case optionSendSize:
			return le32(u.sends), 0, true
		case optionReceiveSize:
			return le32(u.takes), 0, true
		case optionNoSignal:
			return le32(uint32(truth(f.noSigpipe))), 0, true
		case optionRestrictions:
			return le32(f.sock.restrictionsSaid()), 0, true
		case optionError: // said once
			failed := u.failed
			if u.failed = 0; failed != 0 {
				p.socketChanged(f.sock)
			}
			return le32(uint32(failed)), 0, true
		case optionDatagramCount:
			return le32(uint32(len(u.waiting))), 0, true
		case optionToRead: // how long the one is that waits first
			if len(u.waiting) > 0 {
				return le32(uint32(len(u.waiting[0].data))), 0, true
			}
			return le32(0), 0, true
		case optionToSend:
			return le32(0), 0, true
		case optionDefunct: // a socket of the Internet may be taken by default (socreate_internal)
			return le32(uint32(truth(!u.noDefunct))), 0, true
		case optionReuse:
			return flag(u.reuse), 0, true
		case optionShare:
			return flag(u.share), 0, true
		case 0x20, 0x10, optionAlive, optionStamp, optionNoWakeFromSleep, optionNoAPNFallback, optionStampContinuous:
			return flag(u.kept[[2]uint64{a[1], a[2]}] != 0), 0, true
		case optionTrafficClass, optionRecvAnyIf, optionReceiveLeast, optionSendLeast:
			return le32(u.kept[[2]uint64{a[1], a[2]}]), 0, true
		case optionDelegatedUUID, optionDelegated:
			return nil, -eNOPROTOOPT, true
		case optionRandomPort: // SOF_BINDRANDOMPORT, as measured
			return le32(u.kept[[2]uint64{a[1], a[2]}]), 0, true
		case optionNecpClientUUID: // the client's, or sixteen bytes of nothing, as measured
			return append([]byte(nil), u.necpUUID[:]...), 0, true
		case optionNecpListenUUID: // of a socket with no port kept for it outside, as measured
			return nil, -eNOENT, true
		case 2: // SO_ACCEPTCONN
			return nil, -eNOPROTOOPT, true
		case optionLinger:
			return make([]byte, 8), 0, true
		case optionSendTime, optionReceiveTime:
			gives := u.gives[truth(a[2] == optionReceiveTime)]
			return append(le64(uint64(gives/time.Second)), le64(uint64(gives%time.Second/time.Microsecond))...), 0, true
		}
	case a[1] == levelSix && a[2] == optionOnlySix && u.six:
		return le32(uint32(truth(u.only))), 0, true
	case a[1] == 0 && a[2] == optionIPMulticastIfIndex && !u.six:
		if i := p.m.cardOfAddress(u.kept[[2]uint64{0, optionIPMulticastIf}]); i != nil {
			return le32(i.index), 0, true
		}
		return le32(uint32(truth(u.kept[[2]uint64{0, optionIPMulticastIf}] == loopbackOlder))), 0, true
	case a[1] == 0 && (a[2] == optionIPAddMembership || a[2] == optionIPDropMembership):
		if u.six {
			return nil, -eINVAL, true
		}
		return nil, -eNOPROTOOPT, true
	case a[1] == levelSix && (a[2] == optionIPv6JoinGroup || a[2] == optionIPv6LeaveGroup):
		if !u.six {
			return nil, -eINVAL, true
		}
		return nil, -eNOPROTOOPT, true
	case boundInterfaceOption(a):
		if (a[1] == levelSix) != u.six {
			return nil, -eINVAL, true
		}
		return le32(u.kept[[2]uint64{a[1], a[2]}]), 0, true
	case a[1] == levelSix && a[2] == optionOnlySix, a[1] == 0 && (a[2] == 3 || a[2] == 4 || a[2] == 7 || a[2] == 9 || a[2] == 10 || a[2] == 11 || a[2] == 20 || a[2] == 24 || a[2] == 26 || a[2] == 27 || a[2] == 19) && u.six, a[1] == levelSix && (a[2] == 9 || a[2] == 10 || a[2] == 11 || a[2] == 35 || a[2] == 37 || a[2] == optionIPv6UseMinMTU || a[2] == 14) && !u.six, a[1] == levelTCP && a[2] == 1:
		return nil, -eINVAL, true
	case a[1] == levelSix && a[2] == optionIPv6OldPktInfo:
		return le32(u.kept[[2]uint64{levelSix, 61}]), 0, true
	case a[1] == levelSix && a[2] == optionIPv6OldHopLimit:
		return le32(u.kept[[2]uint64{levelSix, 37}]), 0, true
	case a[1] == levelSix && a[2] == 4 && !u.keptOpt(levelSix, 4):
		return le32(0xffffffff), 0, true // IPV6_UNICAST_HOPS uses the route default
	case udpKept(u, a[1], a[2]):
		return le32(u.kept[[2]uint64{a[1], a[2]}]), 0, true
	}
	return nil, 0, false
}

// dgramValidIfIndex reports whether idx names an interface on this machine (0 = none, 1 = lo0, and the host's way out under --network).
func (p *Process) dgramValidIfIndex(idx uint32) bool {
	return idx == 0 || idx == 1 || idx == p.m.outsideIndex()
}

// dgramCommonSetsockopt handles SOL_SOCKET and IPv6 options shared identically by UDP and ICMP
// datagram sockets. handled is false if the caller should proceed with socket-specific options.
func (p *Process) dgramCommonSetsockopt(six bool, kept map[[2]uint64]uint32, gives *[2]time.Duration, a []uint64, stop func(string, []uint64)) (int64, bool) {
	switch {
	case a[1] == levelSocket && (a[2] == optionSendTime || a[2] == optionReceiveTime) && a[4] == 16:
		seconds, micro := int64(p.u64(a[3])), int32(p.u32(a[3]+8))
		if seconds < 0 || seconds > 1000000 || micro < 0 || micro >= 1000000 {
			stop("a time to wait at most that was not measured", a)
			return -eNOSYS, true
		}
		gives[truth(a[2] == optionReceiveTime)] = time.Duration(seconds)*time.Second + time.Duration(micro)*time.Microsecond
		return 0, true
	case a[1] == levelSocket && a[2] == optionDelegatedUUID:
		if a[4] != 16 {
			return -eINVAL, true
		}
		p.read(a[3], 16) // sooptcopyin copies the UUID before the privilege check (EFAULT on bad pointer)
		if p.uid != 0 {
			return -eACCES, true
		}
		stop("setsockopt SO_DELEGATED_UUID by root", a)
		return -eNOSYS, true
	case a[1] == levelSocket && (a[2] == optionTrafficClass || a[2] == optionRecvAnyIf):
		if a[4] < 4 {
			return -eINVAL, true
		}
		// Measured on macOS 27.2.1: accepts optlen >= 4, reading the first 4 bytes.
		value := p.u32(a[3])
		if a[2] == optionRecvAnyIf {
			kept[[2]uint64{a[1], a[2]}] = uint32(truth(value != 0))
			return 0, true
		}
		class, ok := trafficClass(value)
		if !ok {
			return -eINVAL, true
		}
		kept[[2]uint64{a[1], a[2]}] = class
		return 0, true
	case a[1] == levelSix && a[2] == optionIPv6UseMinMTU && a[4] == 4:
		value := p.u32(a[3])
		if !six || int32(value) < -1 || int32(value) > 1 {
			return -eINVAL, true
		}
		kept[[2]uint64{levelSix, optionIPv6UseMinMTU}] = value
		return 0, true
	case a[1] == levelSix && a[2] == optionIPv6BoundIf && a[4] == 4:
		if !six {
			return -eINVAL, true
		}
		value := p.u32(a[3])
		if !p.dgramValidIfIndex(value) {
			return -eNXIO, true
		}
		kept[[2]uint64{levelSix, optionIPv6BoundIf}] = value
		return 0, true
	}
	return 0, false
}

// udpSetsockopt is setsockopt, as measured: that an address or a port may be used again; the
// options that are kept; how much it sends at once and holds (0 is EINVAL, and more than
// 8 MB is 8 MB); how long a receive waits; IPV6_V6ONLY before it has a port (EINVAL after); and
// the older domain's kind of service of one of the newer is EINVAL.
// trafficClass is the class of service a socket keeps for what setsockopt SO_TRAFFIC_CLASS was
// given: one of the ten there are, or one of the three older numbers for three of them, as
// measured on macOS 27.2.1.
func trafficClass(value uint32) (uint32, bool) {
	switch int32(value) {
	case 0, 100, 200, 300, 400, 500, 600, 700, 800, 900:
		return value, true
	case 1:
		return 200, true
	case 2:
		return 700, true
	case 3:
		return 800, true
	}
	return 0, false
}

func (p *Process) udpSetsockopt(f *socketFD, a []uint64) int64 {
	errno := p.udpKeeps(f, a)
	if u := f.sock.udpProto(); errno == 0 && u.host != nil {
		u.host.applyIPOpts(u.kept) // what goes beyond the machine goes as the socket was told
	}
	return errno
}

// RFC 2292 packet info and hop limit share the modern receive flags.
// Setting either, even to zero, selects the old control message kinds.
// The traffic class can still be requested (oldpktinfo.c, udpcontrol.c).
const (
	optionIPv6OldPktInfo  = 19
	optionIPv6OldHopLimit = 20
)

func (p *Process) udpKeeps(f *socketFD, a []uint64) int64 {
	s, u := f.sock, f.sock.udpProto()
	switch {
	case a[1] == levelSix && !u.six: // no option of the newer Internet is one of a socket of the older, as measured of fifteen (tests/kernel/sockets/pktinfo.c)
		return -eINVAL
	case boundInterfaceOption(a):
		return p.setBoundInterface(s, a, u.six, u.mapped || u.six && !u.only && u.farOlder, u.host != nil)
	case a[1] == levelSocket && a[2] == optionRestrictions:
		return p.restrict(s, a)
	case a[1] == levelSocket && a[2] == optionDefunct:
		// SO_DEFUNCTOK (sosetopt): anyone may let the kernel take the socket from a process
		// it puts to sleep, only root say it is not to; nothing here puts one to sleep.
		// As measured of both domains, by a user and by root (tests/kernel/sockets/defunctok.c).
		if a[4] < 4 {
			return -eINVAL
		}
		if p.u32(a[3]) == 0 && p.uid != 0 {
			return -ePERM
		}
		u.noDefunct = p.u32(a[3]) == 0
		return 0
	case a[1] != levelSix || !u.six:
	case a[2] == optionIPv6OldPktInfo || a[2] == optionIPv6OldHopLimit:
		if a[4] != 4 {
			return -eINVAL
		}
		opt := uint64(61)
		if a[2] == optionIPv6OldHopLimit {
			opt = 37
		}
		value := p.u32(a[3])
		u.older = true
		u.kept[[2]uint64{levelSix, opt}] = uint32(truth(value != 0))
		return 0
	case u.older && (a[2] == 61 || a[2] == 37):
		// ip6_ctloutput copies in the int before checking RFC 2292.
		if a[4] == 4 && !p.readableAll(a[3], 4) {
			return -eFAULT
		}
		return -eINVAL
	}
	if errno, ok := p.dgramCommonSetsockopt(u.six, u.kept, &u.gives, a, func(what string, args []uint64) { p.udpStops(s, what, args) }); ok {
		return errno
	}
	if a[1] == levelSocket && a[2] == optionRandomPort {
		// SO_RANDOMPORT: whether a port the kernel chooses is to be one at random, kept as the
		// socket's flag (SOF_BINDRANDOMPORT, 0x1000), which is what is said back. A Mac chooses
		// every UDP port at random already (net.inet.udp.randomize_ports). As measured (macOS
		// 27.3) of both domains: fewer than four bytes are EINVAL, more are taken, and anything
		// but nothing sets it.
		if a[4] < 4 {
			return -eINVAL
		}
		if p.u32(a[3]) != 0 {
			u.kept[[2]uint64{a[1], a[2]}] = 0x1000
		} else {
			delete(u.kept, [2]uint64{a[1], a[2]})
		}
		return 0
	}
	if a[1] == levelSocket && a[2] == optionDelegated {
		return p.delegate(u.kept, a)
	}
	if a[1] == levelSocket && a[2] == 0x1109 && u.port == 0 && !u.connected && u.host == nil {
		// SO_NECP_ATTRIBUTES, which Network.framework tells a socket it is about to use: what it
		// is for, for the network's policy, which is not kept here. A fresh socket of either
		// domain takes it at every length from 0 to 8192, as measured on macOS 27.2.
		_ = p.read(a[3], a[4])
		return 0
	}
	if a[1] == 0 && (a[2] == optionIPMulticastTTL || a[2] == optionIPMulticastLoop) {
		if u.six || (a[4] != 1 && a[4] != 4) {
			return -eINVAL
		}
		var value uint32
		if a[4] == 1 {
			value = uint32(p.read(a[3], 1)[0])
		} else {
			value = p.u32(a[3])
		}
		if a[2] == optionIPMulticastTTL {
			if value > 255 {
				return -eINVAL
			}
			u.kept[[2]uint64{0, optionIPMulticastTTL}] = value
			return 0
		}
		u.kept[[2]uint64{0, optionIPMulticastLoop}] = uint32(truth(value != 0))
		return 0
	}
	if (a[1] == 0 || a[1] == levelSix) && (a[2] == optionGroupJoin || a[2] == optionGroupLeave) {
		return p.udpGroup(s, a)
	}
	if a[1] == 0 && a[2] == optionIPMulticastIfIndex {
		// IP_MULTICAST_IFINDEX: the interface what is sent to a group goes by, by its number,
		// which is one thing with IP_MULTICAST_IF (as measured: the loopback's is said back by
		// that as 127.0.0.1, and 127.0.0.1 by this as the loopback's; 0 is none; more than four
		// bytes are taken, fewer are EINVAL, an interface there is not ENXIO, and a socket of
		// the newer domain EINVAL).
		switch value := uint32(0); {
		case u.six, a[4] < 4:
			return -eINVAL
		default:
			switch value = p.u32(a[3]); {
			case value == 0:
				u.kept[[2]uint64{0, optionIPMulticastIf}] = 0
			case value == 1:
				u.kept[[2]uint64{0, optionIPMulticastIf}] = loopbackOlder
			case value == p.m.outsideIndex() && p.m.cardIndexed(value) != nil && len(p.m.cardIndexed(value).in4) > 0:
				// The card's interface, which is one thing with its first address (in_ifaddrhead's
				// order) to IP_MULTICAST_IF, as measured of the VM's en0 on macOS 27.3.
				u.kept[[2]uint64{0, optionIPMulticastIf}] = le.Uint32(p.m.cardIndexed(value).in4[0].addr[:])
			case value == p.m.outsideIndex():
				p.udpStops(s, "IP_MULTICAST_IFINDEX of the interface that leads outside", a)
				return -eNOSYS
			default:
				return -eNXIO
			}
		}
		return 0
	}
	if a[1] == 0 && (a[2] == optionIPAddMembership || a[2] == optionIPDropMembership) {
		if u.six || a[4] != 8 {
			return -eINVAL
		}
		b := p.read(a[3], 8)
		var key ipv4McastKey
		copy(key.multi[:], b[0:4])
		copy(key.iface[:], b[4:8])
		if key.multi[0] < 224 || key.multi[0] > 239 {
			return -eINVAL
		}
		// The interface is told by its address: the loopback's (127.0.0.1) or one of the
		// card's. A membership is kept by the interface's address, the card's by its first.
		onCard := p.m.cardOfAddress(le.Uint32(key.iface[:])) != nil
		if key.iface != ([4]byte{}) && key.iface != ([4]byte{127, 0, 0, 1}) && !onCard {
			return -eADDRNOTAVAIL
		}
		norm := ipv4McastKey{multi: key.multi, iface: [4]byte{127, 0, 0, 1}}
		switch {
		case onCard:
			norm.iface = key.iface // on the card's interface, by its address
		case key.iface != ([4]byte{}):
		case a[2] == optionIPDropMembership:
			// No interface leaves the group's first membership on any (inp_leave_group with
			// no interface found, imo_match_group of none), in the order they were joined,
			// as measured on macOS 27.3: a socket in it on one interface leaves it there.
			var in []ipv4McastKey
			for k := range u.mcast4 {
				if k.multi == key.multi {
					in = append(in, k)
				}
			}
			if len(in) > 1 {
				p.udpStops(s, "IP_DROP_MEMBERSHIP of no interface from a group joined on more than one, which leaves the first joined", a)
				return -eNOSYS
			}
			if len(in) == 1 {
				norm = in[0]
			}
		default:
			// No interface joins on the one the group's route goes by, or with none the first
			// interface but the loopback that has an address and takes groups
			// (inp_lookup_mcast_ifp): the card's, as measured of the VM's en0 on macOS 27.3
			// (bound to an interface or not, to the loopback too).
			via := p.m.firstCardAddressed()
			if r := p.m.lookupRoute4(key.multi); r != nil {
				via = r.ifp
			}
			switch {
			case via != nil && len(via.in4) > 0:
				norm.iface = via.in4[0].addr
			case via != nil || len(p.m.cardInterfaces) != 0:
				p.udpStops(s, "IP_ADD_MEMBERSHIP of no interface on a machine whose card has no address of the older domain", a)
				return -eNOSYS
			}
			// limit(unmeasured): with no card, IP_ADD_MEMBERSHIP of no interface joins on the loopback, where the source finds no interface (EADDRNOTAVAIL) unless a route to the group goes by it
		}
		if a[2] == optionIPAddMembership {
			if u.mcast4[norm] {
				return -eADDRINUSE
			}
			if u.mcast4 == nil {
				u.mcast4 = map[ipv4McastKey]bool{}
			}
			u.mcast4[norm] = true
			return 0
		}
		if !u.mcast4[norm] {
			return -eADDRNOTAVAIL
		}
		delete(u.mcast4, norm)
		return 0
	}
	if a[1] == levelSix && (a[2] == optionIPv6JoinGroup || a[2] == optionIPv6LeaveGroup) {
		if !u.six || a[4] != 20 {
			return -eINVAL
		}
		b := p.read(a[3], 20)
		var key ipv6McastKey
		copy(key.addr[:], b[:16])
		key.ifindex = le.Uint32(b[16:20])
		if key.addr[0] != 0xff {
			return -eINVAL
		}
		if key.ifindex != 1 && (key.ifindex == 0 || key.ifindex != p.m.outsideIndex()) {
			return -eADDRNOTAVAIL
		}
		if a[2] == optionIPv6JoinGroup {
			if u.mcast6[key] {
				return -eADDRINUSE
			}
			if u.mcast6 == nil {
				u.mcast6 = map[ipv6McastKey]bool{}
			}
			u.mcast6[key] = true
			return 0
		}
		if !u.mcast6[key] {
			return -eADDRNOTAVAIL
		}
		delete(u.mcast6, key)
		return 0
	}
	if a[1] == levelSocket && (a[2] == optionNecpClientUUID || a[2] == optionNecpListenUUID) {
		return p.necpSocketUUID(&u.necpUUID, a)
	}
	if a[4] < 4 && a[1] == levelSocket { // of one byte as measured, of two and three by the source
		return -eINVAL
	}
	if a[1] == 0 && a[2] == 26 && !u.six && a[4] != 4 { // IP_RECVPKTINFO: of less than four bytes EINVAL, of more its first four, as measured (tests/kernel/sockets/pktinfo.c)
		if a[4] < 4 {
			return -eINVAL
		}
	} else if a[4] != 4 {
		p.udpStops(s, "setsockopt with a value that is not four bytes", a)
		return -eNOSYS
	}
	value := p.u32(a[3])
	switch {
	case a[1] == levelSocket && a[2] == optionReuse:
		u.reuse = value != 0
	case a[1] == levelSocket && a[2] == optionShare:
		u.share = value != 0
	case a[1] == levelSocket && a[2] == optionNoSignal:
		f.noSigpipe = value != 0
	case a[1] == levelSocket && (a[2] == optionSendSize || a[2] == optionReceiveSize):
		// sbreserve leaves a live queue in place even when shrinking
		// below its occupancy. Only subsequent appends check sbspace.
		if int32(value) <= 0 {
			return -eINVAL
		}
		high, resized, option := &u.takes, &u.info.ReceiveResized, uint64(optionReceiveLeast)
		if a[2] == optionSendSize {
			high, resized, option = &u.sends, &u.info.SendResized, optionSendLeast
		}
		if value > udpMost && *high == udpMost {
			return -eNOBUFS
		}
		*high, *resized = min(value, udpMost), true
		low := [2]uint64{levelSocket, option}
		u.kept[low] = min(u.kept[low], *high)
	case a[1] == levelSocket && (a[2] == optionReceiveLeast || a[2] == optionSendLeast):
		// SO_RCVLOWAT and SO_SNDLOWAT (tests/kernel/sockets/udpleast.c, as measured): kept and
		// said back, no more than the size it goes with; none and less are EINVAL.
		most := u.takes
		if a[2] == optionSendLeast {
			most = u.sends
		}
		if int32(value) <= 0 {
			return -eINVAL
		}
		low := min(value, most)
		u.kept[[2]uint64{a[1], a[2]}] = low
		// sosetopt checks sb_cc - sb_ctl here, excluding sender
		// addresses. Loopback UDP keeps no queue on the send side.
		writing := a[2] == optionSendLeast
		if !writing {
			if _, payload := u.queuedBytes(); payload < int64(low) {
				return 0
			}
		}
		s.wakeIO(p, !writing, writing)
		p.socketChanged(s)
	case a[1] == levelSix && a[2] == optionOnlySix && u.six && u.port != 0:
		return -eINVAL
	case a[1] == levelSix && a[2] == optionOnlySix && u.six:
		u.only = value != 0
	case a[1] == 0 && a[2] == optionIPMulticastIf:
		if u.six {
			return -eINVAL
		}
		// The loopback's address (127.0.0.1), one of the card's, or none.
		ip := [4]byte(p.read(a[3], 4))
		if ip != ([4]byte{}) && ip != ([4]byte{127, 0, 0, 1}) && p.m.cardOfAddress(value) == nil {
			return -eADDRNOTAVAIL
		}
		u.kept[[2]uint64{0, optionIPMulticastIf}] = value
	case a[1] == levelSix && a[2] == optionIPv6MulticastIf:
		if !u.six || !p.dgramValidIfIndex(value) {
			return -eINVAL
		}
		u.kept[[2]uint64{levelSix, optionIPv6MulticastIf}] = value
	case a[1] == levelSix && a[2] == optionIPv6MulticastHop:
		if !u.six || (int32(value) < -1 || int32(value) > 255) {
			return -eINVAL
		}
		if int32(value) == -1 {
			value = 1
		}
		u.kept[[2]uint64{levelSix, optionIPv6MulticastHop}] = value
	case a[1] == levelSix && a[2] == optionIPv6MulticastLp:
		if !u.six || value > 1 {
			return -eINVAL
		}
		u.kept[[2]uint64{levelSix, optionIPv6MulticastLp}] = value
	case a[1] == 0 && (a[2] == 3 || a[2] == 7 || a[2] == 20 || a[2] == 24 || a[2] == 26 || a[2] == 27) && u.six, a[1] == levelSix && (a[2] == 35 || a[2] == 37) && !u.six: // of the other domain: as measured
		return -eINVAL
	case (a[1] == 0 && a[2] == 19 || a[1] == levelSix && a[2] == 14) && udpKept(u, a[1], a[2]): // the range a port is chosen from: 0, 1 or 2
		switch {
		case value == 3:
			return -eINVAL
		case value > 3 || u.port != 0:
			p.udpStops(s, "setsockopt of the range a port is chosen from, in a way that was not measured", a)
			return -eNOSYS
		}
		u.kept[[2]uint64{a[1], a[2]}] = value
	case a[1] == 0 && a[2] == 26 && !u.six && value != 0 && u.host != nil: // what is said beside a datagram is the loopback's (see udpBeside)
		p.udpStops(s, "setsockopt of IP_RECVPKTINFO on a socket beyond this machine", a)
		return -eNOSYS
	case (a[1] == levelSocket && (a[2] == optionNoWakeFromSleep || a[2] == optionNoAPNFallback || a[2] == optionStampContinuous) || a[1] == 0 && (a[2] == 7 || a[2] == 20 || a[2] == 24 || a[2] == 26 || a[2] == 27 || a[2] == 28) || a[1] == levelSix && (a[2] == 35 || a[2] == 37 || a[2] == 62 || a[2] == 61)) && udpKept(u, a[1], a[2]): // said back as 1 (or option flag for SOL_SOCKET)
		u.kept[[2]uint64{a[1], a[2]}] = uint32(truth(value != 0))
	case a[1] == levelSix && a[2] == 4: // IPV6_UNICAST_HOPS
		if value > 255 && value != 0xFFFFFFFF {
			return -eINVAL
		}
		u.kept[[2]uint64{levelSix, 4}] = value
		// ip6_ctloutput writes the low byte (including -1) to
		// ip_ttl only when INP_IPV4 is set at this point.
		if !u.only && (u.mapped || u.farOlder || u.far == 0 && (u.port == 0 || u.any)) {
			u.kept[[2]uint64{0, 4}] = uint32(byte(value))
		}
	case udpKept(u, a[1], a[2]) && value <= 255:
		u.kept[[2]uint64{a[1], a[2]}] = value
	case a[1] == levelSix && a[2] == 36 && value != 0xFFFFFFFF:
		return -eINVAL
	case a[1] == levelSix && a[2] == 36 && u.six && value == 0xFFFFFFFF: // and of the class, said back as 0
		u.kept[[2]uint64{a[1], a[2]}] = 0
	default:
		p.udpStops(s, "setsockopt", a)
		return -eNOSYS
	}
	return 0
}

// soshutdownlock_final flushes the read side before checking the
// write side. SHUT_RDWR can therefore change state even on ENOTCONN.
func (p *Process) udpShutdown(s *socket, a []uint64) int64 {
	how := uint32(a[1])
	if how > 2 {
		return -eINVAL
	}
	if how != 1 {
		if s.cantReceive {
			return -eNOTCONN
		}
		s.cantReceive = true
		u := s.udpProto()
		s.selecting[0] = false
		u.udpQueue, u.takes, u.gives[1] = udpQueue{}, 0, 0
		u.kept[[2]uint64{levelSocket, optionReceiveLeast}] = 0
	}
	if how != 0 {
		if s.cantSend {
			if how == 2 {
				s.wakeIO(p, true, false)
				p.socketChanged(s)
			}
			return -eNOTCONN
		}
		s.cantSend = true
	}
	s.wakeIO(p, how != 1, how != 0)
	p.socketChanged(s)
	return 0
}

// udpDropPort removes s from m.udpPorts[u.port] if present.
func (m *Machine) udpDropPort(s *socket) {
	u := s.udpProto()
	held := m.udpPorts[u.port]
	for i, other := range held {
		if other == s {
			m.udpPorts[u.port] = append(held[:i:i], held[i+1:]...)
			break
		}
	}
	if len(m.udpPorts[u.port]) == 0 {
		delete(m.udpPorts, u.port)
	}
}

// udpClosed is the last descriptor of one closing: its port is free at once, and what waited
// is gone.
func (p *Process) udpClosed(s *socket) {
	// limit(divergence): Count UDP PCB disposal on final close, without XNU's deferred garbage collection.
	p.m.udpGeneration += 2
	p.nstatClosed(s)
	u := s.udpProto()
	if u.host != nil {
		u.host.close()
		u.host = nil
	}
	p.m.udpDropPort(s)
	u.udpQueue = udpQueue{}
}

// necpSocketUUID is setsockopt of the NECP client a socket of the internet is given to
// (SO_NECP_CLIENTUUID), or listens for (SO_NECP_LISTENUUID), as measured on macOS 27.2.1
// with a client of the process's own and with none: fewer than sixteen bytes are EINVAL
// and of more the first sixteen are read; none at all is EINVAL; one that is no client of
// this process is ENOENT and leaves the socket with none. A client's is kept. To listen
// for one is EINVAL, as its client has kept no port.
func (p *Process) necpSocketUUID(kept *[16]byte, a []uint64) int64 {
	if a[4] < 16 {
		return -eINVAL
	}
	cid := [16]byte(p.read(a[3], 16))
	listens := a[2] == optionNecpListenUUID
	if !listens {
		*kept = [16]byte{}
	}
	if cid == ([16]byte{}) {
		return -eINVAL
	}
	for _, of := range p.fds {
		nc, ok := of.(*necpClientFD)
		if !ok || nc.clients[cid] == nil && nc.flows[cid] == nil {
			continue
		}
		if listens {
			return -eINVAL
		}
		*kept = cid
		return 0
	}
	return -eNOENT
}

// udpGroup is MCAST_JOIN_GROUP and MCAST_LEAVE_GROUP, {an interface's number, a group's address}
// of 132 bytes: the socket is in the group on that interface or in it no more, one thing with
// the older ways to say so (IP_ADD_MEMBERSHIP, IPV6_JOIN_GROUP). As measured of the loopback
// (tests/kernel/sockets/sendgroups.c): to join twice is EADDRINUSE and to leave what was not joined
// EADDRNOTAVAIL, as an interface there is not is; fewer bytes, an address that is not a group's
// or of the other domain or of no length, and the other domain's level are EINVAL, nowhere is
// EFAULT, and more bytes are taken. No interface (0) stops, a Mac choosing one by its routes.
func (p *Process) udpGroup(s *socket, a []uint64) int64 {
	u := s.udpProto()
	switch {
	case a[4] < 132:
		return -eINVAL
	case !p.readableAll(a[3], 132):
		return -eFAULT
	}
	b := p.read(a[3], 132)
	index, length, family := le.Uint32(b), b[4], b[5]
	join := a[2] == optionGroupJoin
	switch {
	case (a[1] == levelSix) != u.six:
		return -eINVAL
	case !u.six && (family != domainInternet || length != 16 || b[8] < 224 || b[8] > 239):
		return -eINVAL
	case u.six && (family != domainSix || length != 28 || b[12] != 0xFF):
		return -eINVAL
	}
	card := p.m.cardIndexed(index)
	switch {
	case index == 0, index != 1 && index == p.m.outsideIndex() && !u.six && (card == nil || len(card.in4) == 0):
		p.udpStops(s, "a group joined or left on no interface, or on the one that leads outside,", a)
		return -eNOSYS
	case index != 1 && index != p.m.outsideIndex():
		return -eADDRNOTAVAIL
	}
	var in bool
	four := ipv4McastKey{multi: [4]byte(b[8:12]), iface: [4]byte{127, 0, 0, 1}}
	if index != 1 && card != nil && !u.six {
		four.iface = card.in4[0].addr // the card's interface, kept by its address as IP_ADD_MEMBERSHIP keeps it
	}
	six := ipv6McastKey{addr: [16]byte(b[12:28]), ifindex: index}
	if in = u.mcast4[four]; u.six {
		in = u.mcast6[six]
	}
	switch {
	case join && in:
		return -eADDRINUSE
	case !join && !in:
		return -eADDRNOTAVAIL
	case !join && u.six:
		delete(u.mcast6, six)
	case !join:
		delete(u.mcast4, four)
	case u.six:
		if u.mcast6 == nil {
			u.mcast6 = map[ipv6McastKey]bool{}
		}
		u.mcast6[six] = true
	default:
		if u.mcast4 == nil {
			u.mcast4 = map[ipv4McastKey]bool{}
		}
		u.mcast4[four] = true
	}
	return 0
}

// udpSendGroup is a send to a group's address by the loopback, which is where a socket told to
// (IP_MULTICAST_IF, IP_MULTICAST_IFINDEX, IPV6_MULTICAST_IF, or the loopback's scope in the
// address) sends it; a send it was not told the way of is not this one's. As measured on macOS
// 27.2.1 (tests/kernel/sockets/sendgroups.c): every socket at the port that is in the group and
// bound to every address gets it, the sender too, from 127.0.0.1 or ::1 at the sender's port;
// one that is in another group, in none, at another port or bound to 127.0.0.1 does not, and
// nobody does if the sender was told that it is not to come back (IP_MULTICAST_LOOP,
// IPV6_MULTICAST_LOOP). Of the newer domain only what a socket bound to ::1 sends comes back:
// one bound to every address sends it and nobody gets it. How far it goes is what the sender
// was told for groups (1 at first). Stopping: something sent beside it, and a socket in the
// group that is connected.
func (p *Process) udpSendGroup(f *socketFD, data []byte, addr, size uint64, beside []byte) (int64, bool) {
	s, u := f.sock, f.sock.udpProto()
	var group []byte
	var port uint16
	var comes bool
	if !u.six {
		if size != 16 {
			return 0, false
		}
		b := p.read(addr, 16)
		if b[1] != domainInternet || b[4] < 224 || b[4] > 239 {
			return 0, false
		}
		if via := p.m.cardOfAddress(u.kept[[2]uint64{0, optionIPMulticastIf}]); via != nil {
			return p.cardSendGroup(f, via, b[4:8], uint16(b[2])<<8|uint16(b[3]), data, beside)
		}
		if u.kept[[2]uint64{0, optionIPMulticastIf}] != loopbackOlder {
			return 0, false
		}
		group, port = b[4:8], uint16(b[2])<<8|uint16(b[3])
		comes = u.kept[[2]uint64{0, optionIPMulticastLoop}] != 0
	} else {
		if size != 28 {
			return 0, false
		}
		b := p.read(addr, 28)
		scope := le.Uint32(b[24:])
		if b[1] != domainSix || b[8] != 0xFF {
			return 0, false
		}
		by := scope
		if by == 0 {
			by = u.kept[[2]uint64{levelSix, optionIPv6MulticastIf}]
		}
		if via := p.m.cardIndexed(by); via != nil && by != 1 {
			return p.cardSendGroup(f, via, b[8:24], uint16(b[2])<<8|uint16(b[3]), data, beside)
		}
		if scope != 1 && (scope != 0 || u.kept[[2]uint64{levelSix, optionIPv6MulticastIf}] != 1) {
			return 0, false
		}
		group, port = b[8:24], uint16(b[2])<<8|uint16(b[3])
		comes = u.kept[[2]uint64{levelSix, optionIPv6MulticastLp}] != 0 && u.port != 0 && !u.any && !u.mapped
	}
	switch {
	case port == 0:
		return 0, false
	case len(beside) != 0:
		p.udpStops(s, "sendmsg to a group with something beside the bytes", nil)
		return -eNOSYS, true
	}
	if errno := p.udpPlaced(s); errno != 0 {
		return errno, true
	}
	p.m.nstatMulticast(s)
	u.info.LastOutIf = 1
	if !comes {
		return int64(len(data)), true
	}
	service, hops := u.kept[[2]uint64{0, 3}], u.kept[[2]uint64{0, optionIPMulticastTTL}]
	if u.six {
		service, hops = u.kept[[2]uint64{levelSix, 36}], u.kept[[2]uint64{levelSix, optionIPv6MulticastHop}]
	}
	for _, r := range append([]*socket(nil), p.m.udpPorts[port]...) {
		o := r.udpProto()
		in := !o.six && !u.six && o.mcast4[ipv4McastKey{multi: [4]byte(group), iface: [4]byte{127, 0, 0, 1}}] ||
			o.six && u.six && o.mcast6[ipv6McastKey{addr: [16]byte(group), ifindex: 1}]
		switch {
		case !in, !o.any && !u.six: // one bound to 127.0.0.1 gets none of it, as measured
			continue
		case o.connected, !o.any, o.mapped, r.cantReceive, r.cantSend:
			p.udpStops(s, "a datagram to a group with a socket in it that is connected, bound to an address of the newer domain, or receives no more", nil)
			return -eNOSYS, true
		}
		p.m.nstatMulticast(r)
		stamp, contStamp, rest := p.m.udpBesideTo(o, service, hops, group)
		packet := udpDatagram{
			headroom: u.info.Headroom, multicast: true, overhead: o.recordOverhead(p.m), data: data, port: u.port,
			older: !u.six, stamp: stamp, contStamp: contStamp, beside: rest,
		}
		if !p.udpDeliver(s, r, packet) {
			return -eNOSYS, true
		}
	}
	return int64(len(data)), true
}

// udpRoom is whether a socket has room for a datagram of n bytes: how much a Mac's holds is by
// what its kernel keeps a datagram in, which is 16 to 32 bytes more than the datagram, as
// measured of two sizes: what fits by the larger is taken, what does not by the smaller is
// lost, and between the two the run stops.
func (r *socket) udpRoom(n int) (lost, stops bool) {
	u := r.udpProto()
	least, most := uint64(n)+16, uint64(n)+32
	for _, d := range u.waiting {
		least, most = least+uint64(len(d.data))+16, most+uint64(len(d.data))+32
	}
	switch {
	case least > uint64(u.takes): // lost, and the sender is not told: as measured
		return true, false
	case most > uint64(u.takes), len(u.waiting) >= 1000, uint64(len(u.waiting)+1)*256 > uint64(u.takes): // a Mac told to hold 4096 kept 17 to 22 small ones, and 171 told 32768
		return false, true
	}
	return false, false
}

// delegate is SO_DELEGATED (so_set_effective_pid): the socket is said to be used on behalf of
// another process, whose number is kept for it, or of none when it is the caller's. As measured
// (macOS 27.3) of both domains, as a user and as root: fewer than four bytes are EINVAL and more
// are taken; 0 is EINVAL; another's number is EACCES but to root or a process entitled to
// delegate a socket; a number no process has (a negative one too) is then ESRCH. What is said of
// the socket by the network's statistics and policy on the other's behalf is not modelled.
// limit(divergence): a delegated socket's statistics and policy are not the other process's: neither is modelled of a socket
func (p *Process) delegate(kept map[[2]uint64]uint32, a []uint64) int64 {
	if a[4] < 4 {
		return -eINVAL
	}
	pid := int32(p.u32(a[3]))
	switch {
	case pid == 0:
		return -eINVAL
	case uint32(pid) != p.pid && p.uid != 0 && !p.hasBoolEntitlement("com.apple.private.network.socket-delegate"):
		return -eACCES
	case pid < 0 || uint32(pid) != launchdPID && p.m.process(uint32(pid)) == nil:
		return -eSRCH
	case uint32(pid) == p.pid:
		delete(kept, [2]uint64{levelSocket, optionDelegated})
	default:
		kept[[2]uint64{levelSocket, optionDelegated}] = uint32(pid)
	}
	return 0
}
