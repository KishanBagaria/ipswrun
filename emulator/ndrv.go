package emulator

import "slices"

// A network driver socket (PF_NDRV, raw, any protocol), root's, is how a program sends and
// receives whole frames on an interface for a protocol of its own: EAP8021X opens one on each
// Ethernet interface for 802.1X (EAPOL), and listens there for an authenticator. It is bound to
// an interface by name, which attaches PF_NDRV to the interface; it says which frames are its
// (an ether type) by NDRV_SETDMXSPEC, which attaches a protocol family of its choosing with that
// demultiplexing; it adds groups of the link the interface is to take (NDRV_ADDMULTICAST); what
// it sends goes to the driver as it is, and what the interface receives of its ether type comes
// to it whole, from the frame's destination.
//
// As xnu's bsd/net/ndrv.c has it, and as measured on a feth interface in a virtual Mac of macOS
// 27.2 (as root): its sizes and options, the errors of bind, of the options, of a send with no
// address, and of one larger than it holds; the kernel events and routing messages each step
// brings; and what it receives. Only an interface of the network card can be bound here.
//
// A frame shorter than an Ethernet header sent by one such socket to another interface's panics
// that kernel (an mbuf of length -1 where it is received, measured once, by accident); it is not
// measured further, and stops here.

const (
	domainNDRV      = 27   // PF_NDRV, AF_NDRV
	ndrvRoom        = 8192 // NDRVSNDQ and NDRVRCVQ: what it holds to send and to receive, as measured
	ndrvSendLeast   = 2048 // SO_SNDLOWAT, as measured
	ndrvDemuxMost   = 10   // NDRV_PROTODEMUX_COUNT
	ndrvSpecSize    = 24   // sizeof(struct ndrv_protocol_desc64)
	ndrvEtherType   = 4    // NDRV_DEMUXTYPE_ETHERTYPE (DLIL_DESC_ETYPE2)
	domainLinkLevel = 18   // AF_LINK
	ndrvGroupMost   = 1024 // net.ndrv.multi_max_count
)

// ndrvSock is socket(PF_NDRV, SOCK_RAW, any protocol).
type ndrvSock struct {
	baseProto
	kernelQueue
	named     []byte     // nd_laddr: the name it was bound by, as it is kept, once a bind was tried
	ifp       *kextIfnet // nd_if: the interface it is bound to
	family    uint32     // nd_proto_family: 0, PF_NDRV once bound, or the family its spec attached
	types     [][2]byte  // the ether types of its spec
	groups    [][]byte   // the groups of the link it added, the last first (nd_multiaddrs)
	peer      []byte     // nd_faddr: the name it was connected to
	noDefunct bool
}

func (*ndrvSock) kernelRoom() int { return ndrvRoom }

func (p *Process) ndrvSocket() int64 {
	if p.full() {
		return -eMFILE
	}
	p.m.pipes++
	p.m.ndrvOpen++
	pair := &socketPair{id: p.m.pipes}
	one, never := &socket{proto: &ndrvSock{}, pair: pair, privileged: true}, &socket{pair: pair, second: true}
	one.peer, never.peer = never, one
	const readWrite = 2 // O_RDWR
	return int64(p.newFD(newSocketFD(one, readWrite)))
}

// bind is ndrv_bind: the name is kept even if no interface has it (so a second bind is EINVAL
// either way), EADDRNOTAVAIL of a name no interface has, and PF_NDRV attached to the interface
// (dlil's events, and the interface brought up, as of any protocol attached).
func (n *ndrvSock) bind(p *Process, s *socket, a []uint64) int64 {
	if errno := streamDestination(p, a[1], uint32(a[2])); errno != 0 {
		return errno
	}
	if a[1] == 0 {
		return -eINVAL
	}
	if n.named != nil {
		return -eINVAL
	}
	sa := p.read(a[1], uint64(uint32(a[2]))) // a socklen_t: the register's upper half is not looked at
	if len(sa) != 18 {
		p.unimplemented("a network driver socket bound by a name that is not a sockaddr_ndrv, which was not measured", a)
		return -eNOSYS
	}
	n.named = append([]byte{18}, sa[1:]...)
	name := sa[2:18]
	if k := slices.Index(name, 0); k >= 0 {
		name = name[:k]
	} else {
		p.unimplemented("a network driver socket bound by a name that is not ended", a)
		return -eNOSYS
	}
	if len(name) == 0 {
		return -eINVAL
	}
	i := p.m.cardNamed(append(slices.Clone(name), 0))
	if i == nil {
		if p.m.interfaceExists(string(name)) {
			p.unimplemented("a network driver socket bound to an interface other than the network card's", a)
			return -eNOSYS
		}
		return -eADDRNOTAVAIL
	}
	if errno := p.m.attachProtocol(p, i, domainNDRV); errno != 0 && errno != -eEXIST {
		return errno
	}
	n.ifp, n.family = i, domainNDRV
	return 0
}

// interfaceExists says whether the machine has an interface of that name other than the card's.
func (m *Machine) interfaceExists(name string) bool {
	if name == "lo0" {
		return true
	}
	o := m.outside()
	return o != nil && o.card == nil && o.name == name
}

// connect is soconnect of a raw socket: one connected is disconnected first, and then
// ndrv_connect keeps the name, whatever it is (EINVAL of one shorter than a sockaddr_ndrv).
func (n *ndrvSock) connect(p *Process, f *socketFD, a []uint64) int64 {
	if a[1] == 0 {
		return -eINVAL
	}
	if errno := streamDestination(p, a[1], uint32(a[2])); errno != 0 {
		return errno
	}
	if uint32(a[2]) < 18 {
		return -eINVAL
	}
	n.peer = append([]byte{18}, p.read(a[1]+1, 17)...)
	return 0
}

// send is sosend and ndrv_output: an address is needed, or a connection, though it is not looked
// at (EDESTADDRREQ); one larger than it holds is EMSGSIZE; control data is EOPNOTSUPP; the
// frame goes to the interface's driver as it is (ifnet_output_raw).
func (n *ndrvSock) sendFrame(p *Process, f *socketFD, data []byte, named bool, beside bool, flags uint64) int64 {
	switch {
	case f.sock.cantSend:
		return p.brokenPipe(f, flags&messageNoSignal != 0)
	case !named && n.peer == nil:
		return -eDESTADDRREQ
	case len(data) > ndrvRoom:
		return -eMSGSIZE
	case beside:
		return -eOPNOTSUPP
	case flags&^(messageDontWait|messageNoSignal) != 0:
		p.unimplemented("a send of a network driver socket with flags", []uint64{flags})
		return -eNOSYS
	case n.ifp == nil:
		p.unimplemented("a send of a network driver socket that is not bound to an interface", nil)
		return -eNOSYS
	case len(data) < 14:
		p.unimplemented("a frame shorter than an Ethernet header sent by a network driver socket, which panics a Mac's kernel where it is received", []uint64{uint64(len(data))})
		return -eNOSYS
	case len(data) > 14+int(n.ifp.mtu):
		p.unimplemented("a frame longer than the interface's MTU sent by a network driver socket, which was not measured", []uint64{uint64(len(data))})
		return -eNOSYS
	}
	p.m.cardSend(n.ifp, slices.Clone(data))
	return int64(len(data))
}

func (n *ndrvSock) send(p *Process, f *socketFD, data []byte, flags uint64, written bool) int64 {
	r := n.sendFrame(p, f, data, false, false, flags)
	if written && r > 0 {
		f.flags |= flagWritten
	}
	return r
}

func (n *ndrvSock) sendto(p *Process, f *socketFD, a []uint64) int64 {
	if a[3]&messageSkipFilter != 0 {
		return -ePERM
	}
	if errno := streamDestination(p, a[4], uint32(a[5])); errno != 0 {
		return errno
	}
	return n.sendFrame(p, f, p.read(a[1], a[2]), a[4] != 0, false, a[3])
}

func (n *ndrvSock) sendmsg(p *Process, f *socketFD, h messageHeader, a []uint64) int64 {
	if a[2]&messageSkipFilter != 0 {
		return -ePERM
	}
	if errno := streamDestination(p, h.name, h.nameSize); errno != 0 {
		return errno
	}
	return n.sendFrame(p, f, p.readMessage(h), h.name != 0, h.beside != 0, a[2])
}

func (*ndrvSock) recvfrom(p *Process, f *socketFD, a []uint64) int64 {
	return recvfromWithAddr(p, f, a)
}

func (n *ndrvSock) shutdown(p *Process, s *socket, a []uint64) int64 {
	p.unimplemented("shutdown of a network driver socket", a)
	return -eNOSYS
}

func (n *ndrvSock) getsockname(p *Process, _ *socket, a []uint64) int64 {
	if n.named == nil {
		return -eINVAL
	}
	return p.socketName(a, n.named)
}

func (n *ndrvSock) getpeername(p *Process, _ *socket, a []uint64) int64 {
	if n.peer == nil {
		return -eNOTCONN
	}
	return p.socketName(a, n.peer)
}

func (n *ndrvSock) getsockopt(p *Process, f *socketFD, a []uint64) int64 {
	if a[1] != levelSocket {
		p.unimplemented("getsockopt of a network driver socket at its own level", a)
		return -eNOSYS
	}
	var value uint32
	switch a[2] {
	case optionType:
		value = socketRaw
	case optionSendSize, optionReceiveSize:
		value = ndrvRoom
	case optionSendLeast:
		value = ndrvSendLeast
	case optionReceiveLeast:
		value = 1
	case optionError:
		value = 0
	case optionToRead: // the first frame that waits, as measured
		value = n.firstKernelMessage()
	case optionDefunct:
		value = uint32(truth(!n.noDefunct))
	case optionNoSignal:
		value = uint32(truth(f.noSigpipe))
	default:
		p.unimplemented("getsockopt of a network driver socket that was not measured", a)
		return -eNOSYS
	}
	return p.writeSockOptU32(a, value)
}

// setsockopt is ndrv_ctloutput below the socket's own level, whatever the level: the spec set
// and taken away, groups added and taken away, ENOTSUP of any other.
func (n *ndrvSock) setsockopt(p *Process, f *socketFD, a []uint64) int64 {
	if a[1] == levelSocket {
		switch {
		case a[2] == optionDefunct && a[4] >= 4:
			if p.u32(a[3]) == 0 && p.uid != 0 {
				return -ePERM
			}
			n.noDefunct = p.u32(a[3]) == 0
			return 0
		case a[2] == optionNoSignal && a[4] >= 4:
			f.noSigpipe = p.u32(a[3]) != 0
			return 0
		}
		p.unimplemented("setsockopt of a network driver socket that was not measured", a)
		return -eNOSYS
	}
	switch a[2] {
	case 2: // NDRV_DELDMXSPEC
		if a[3] != 0 || a[4] != 0 {
			return -eINVAL
		}
		if n.family == domainNDRV || n.family == 0 {
			return -eINVAL
		}
		p.m.detachProtocol(p, n.ifp, n.family)
		n.family, n.types = domainNDRV, nil
		return 0
	case 4: // NDRV_SETDMXSPEC
		return n.setSpec(p, a)
	case 5: // NDRV_ADDMULTICAST
		return n.addGroup(p, a)
	case 6: // NDRV_DELMULTICAST
		return n.dropGroup(p, a)
	}
	return -eNOTSUP
}

// setSpec is ndrv_setspec and ether_add_proto: a family of its own attached to the interface,
// taking the frames of the ether types it gives (EADDRINUSE of one another family takes).
func (n *ndrvSock) setSpec(p *Process, a []uint64) int64 {
	switch {
	case n.family != domainNDRV:
		return -eBUSY
	case n.ifp == nil:
		return -eINVAL
	case a[4] != ndrvSpecSize:
		return -eINVAL
	}
	spec := p.read(a[3], ndrvSpecSize)
	version, family, count, list := le.Uint32(spec), le.Uint32(spec[4:]), le.Uint32(spec[8:]), le.Uint64(spec[16:])
	switch {
	case family == domainNDRV:
		return -eINVAL
	case version > 1:
		return -eNOTSUP
	case version < 1, count > ndrvDemuxMost, count == 0:
		return -eINVAL
	}
	var types [][2]byte
	for k := range uint64(count) {
		d := p.read(list+32*k, 32)
		kind, length := le.Uint16(d), le.Uint16(d[2:])
		switch {
		case kind < ndrvEtherType:
			return -eNOTSUP
		case length > 28:
			return -eINVAL
		case kind != ndrvEtherType:
			p.unimplemented("a network driver socket's spec of an 802.2 SAP or SNAP, which is not modelled", []uint64{uint64(kind)})
			return -eNOSYS
		case length != 2:
			return -eINVAL
		}
		types = append(types, [2]byte(d[4:6]))
	}
	// ifnet_attach_protocol: no family is EINVAL, one attached EEXIST, and an ether type
	// another protocol takes, or this spec gives twice, EADDRINUSE (ether_add_proto).
	i := n.ifp
	switch {
	case family == 0:
		return -eINVAL
	case i.protocols[family]:
		return -eEXIST
	}
	for k, t := range types {
		if p.m.etherTypeTaken(i, t) || slices.Contains(types[:k], t) {
			return -eADDRINUSE
		}
	}
	n.family, n.types = family, types
	p.m.attachProtocol(p, i, family)
	return 0
}

// etherTypeTaken says whether a protocol attached to the interface takes frames of that ether
// type: the Internet's (IP and ARP), the newer domain's, or another network driver socket's.
func (m *Machine) etherTypeTaken(i *kextIfnet, t [2]byte) bool {
	switch {
	case i.protocols[pfInet] && (t == [2]byte{8, 0} || t == [2]byte{8, 6}):
		return true
	case i.protocols[pfInet6] && t == [2]byte{0x86, 0xdd}:
		return true
	}
	return m.ndrvFor(i, t) != nil
}

// ndrvFor is the network driver socket bound to the interface whose spec takes that ether type.
func (m *Machine) ndrvFor(i *kextIfnet, t [2]byte) *socket {
	for _, q := range m.procs {
		for _, f := range q.fds {
			if sf, ok := f.(*socketFD); ok {
				if n, ok := sf.sock.proto.(*ndrvSock); ok && n.ifp == i && slices.Contains(n.types, t) {
					return sf.sock
				}
			}
		}
	}
	return nil
}

// addGroup is ndrv_do_add_multicast and if_addmulti_anon: a group of the link the interface is
// to take, a sockaddr_dl as long as it says (EINVAL), not one it added already (EEXIST), and a
// group (EADDRNOTAVAIL); new to the interface, it is told to the routing sockets and the driver.
func (n *ndrvSock) addGroup(p *Process, a []uint64) int64 {
	switch {
	case a[3] == 0 || a[4] < 2 || a[1] != 0 || a[4] > 255:
		return -eINVAL
	case n.ifp == nil:
		return -eNXIO
	case len(n.groups) >= ndrvGroupMost:
		return -ePERM
	}
	sa := p.read(a[3], a[4])
	if uint64(sa[0]) != a[4] {
		return -eINVAL
	}
	for _, g := range n.groups {
		if string(g) == string(sa) {
			return -eEXIST
		}
	}
	mac, errno := linkGroupOf(p, sa)
	if errno != 0 {
		return errno
	}
	if mac[0]&1 == 0 || n.ifp.flags&iffMulticast == 0 {
		return -eADDRNOTAVAIL
	}
	n.groups = append([][]byte{sa}, n.groups...)
	p.m.joinLinkGroup(p, n.ifp, mac)
	return 0
}

// linkGroupOf is the address of a link-level group as copy_and_normalize reads it: of AF_LINK,
// the link-level address it carries. One of AF_UNSPEC (the six bytes after the family) was not
// measured, and stops.
func linkGroupOf(p *Process, sa []byte) ([]byte, int64) {
	if sa[1] != 18 || len(sa) < 8 || int(sa[5])+int(sa[6])+int(sa[7])+8 > len(sa) || sa[6] == 0 {
		p.unimplemented("a group of the link given a network driver socket that is not a link-level address with one, which was not measured", nil)
		return nil, -eNOSYS
	}
	if sa[6] != 6 {
		p.unimplemented("a group of the link given a network driver socket that is not an Ethernet address", nil)
		return nil, -eNOSYS
	}
	return slices.Clone(sa[8+int(sa[5]):][:6]), 0
}

// dropGroup is ndrv_do_remove_multicast: one it added, taken away from the interface.
func (n *ndrvSock) dropGroup(p *Process, a []uint64) int64 {
	switch {
	case a[3] == 0 || a[4] < 2 || a[4] > 255 || a[1] != 0:
		return -eINVAL
	case n.ifp == nil || len(n.groups) == 0:
		return -eNXIO
	}
	sa := p.read(a[3], a[4])
	if uint64(sa[0]) != a[4] {
		return -eINVAL
	}
	k := slices.IndexFunc(n.groups, func(g []byte) bool { return string(g) == string(sa) })
	if k < 0 {
		return -eNOENT
	}
	n.groups = slices.Delete(n.groups, k, k+1)
	mac, _ := linkGroupOf(p, sa)
	p.m.leaveLinkGroup(p, n.ifp, mac)
	return 0
}

// joinLinkGroup is if_addmulti of a group of the link: one more holds it if it is held;
// otherwise it is the interface's, told to the routing sockets (RTM_NEWMADDR, of the link's
// family) and to the driver (SIOCADDMULTI).
func (m *Machine) joinLinkGroup(p *Process, i *kextIfnet, mac []byte) {
	if c := i.group(mac); c != nil {
		c.refs++
		return
	}
	i.groups = append([]*cardGroup{{addr: mac, refs: 1}}, i.groups...)
	p.routeMessage(domainLinkLevel, linkGroupMessage(i, mac, rtmNewMaddr))
	p.driverIoctlNothing(i, 0x80206931) // SIOCADDMULTI
}

// leaveLinkGroup is if_delmulti of a group of the link: one fewer holds it, and with none it is
// not the interface's, told (RTM_DELMADDR) and the driver told (SIOCDELMULTI).
func (m *Machine) leaveLinkGroup(p *Process, i *kextIfnet, mac []byte) {
	c := i.group(mac)
	if c == nil {
		return
	}
	if c.refs--; c.refs > 0 {
		return
	}
	i.dropGroup(c)
	p.routeMessage(domainLinkLevel, linkGroupMessage(i, mac, rtmDelMaddr))
	p.driverIoctlNothing(i, 0x80206932) // SIOCDELMULTI
}

// linkGroupMessage is rt_newmaddrmsg of a group of the link: the interface and the group, as
// measured.
func linkGroupMessage(i *kextIfnet, mac []byte, kind byte) []byte {
	m := append(le16(0), 5, kind)
	m = append(m, le32(rtaIfp|rtaIfa, 0)...)
	m = append(m, le16(uint16(i.index), 0)...)
	m = append(m, (*Process)(nil).linkAddress(i)...)
	m = append(m, linkGroup(mac)...)
	le.PutUint16(m, uint16(len(m)))
	return m
}

// close is ndrv_do_detach: its groups taken away, its family detached, and PF_NDRV detached
// from the interface when no other such socket is bound to it.
func (n *ndrvSock) close(p *Process, s *socket, waits bool) {
	if i := n.ifp; i != nil {
		for _, g := range n.groups {
			mac, _ := linkGroupOf(p, g)
			p.m.leaveLinkGroup(p, i, mac)
		}
		n.groups = nil
		if n.family != domainNDRV && n.family != 0 {
			p.m.detachProtocol(p, i, n.family)
		}
		n.ifp = nil
		if !p.m.ndrvBound(i) {
			p.m.detachProtocol(p, i, domainNDRV)
		}
	}
	p.m.ndrvOpen--
	n.kernelQueue.close(p, s, waits)
}

// ndrvBound says whether a network driver socket is bound to the interface.
func (m *Machine) ndrvBound(i *kextIfnet) bool {
	for _, q := range m.procs {
		for _, f := range q.fds {
			if sf, ok := f.(*socketFD); ok {
				if n, ok := sf.sock.proto.(*ndrvSock); ok && n.ifp == i {
					return true
				}
			}
		}
	}
	return false
}

// ndrvReceived is ndrv_input: a frame for a socket whose spec takes its ether type, whole, from
// the frame's destination (a sockaddr_dl of AF_NDRV); dropped if the socket has no room.
func (m *Machine) ndrvReceived(i *kextIfnet, frame []byte) bool {
	s := m.ndrvFor(i, [2]byte(frame[12:14]))
	if s == nil {
		return false
	}
	n := s.proto.(*ndrvSock)
	if len(s.data)+len(frame) > ndrvRoom || s.cantReceive {
		return true
	}
	from := make([]byte, 20)
	from[0], from[1], from[4], from[6] = 20, domainNDRV, 6, 6
	copy(from[8:], frame[:6])
	n.messages = append(n.messages, datagram{data: slices.Clone(frame), from: from})
	s.data = append(s.data, frame...)
	s.tell(true, false)
	if p := m.kext.anyProcess(); p != nil {
		p.socketChanged(s)
	}
	return true
}

func (n *ndrvSock) ioctl(p *Process, f *socketFD, a []uint64) int64 {
	if uint32(a[1]) == ioctlNonblocking {
		f.setNonblock(p, a[2])
		return 0
	}
	p.unimplemented("ioctl of a network driver socket that was not measured", a)
	return -eNOSYS
}
