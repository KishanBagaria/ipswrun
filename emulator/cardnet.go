package emulator

import (
	"crypto/sha256"
	"slices"
)

// The machine's own network layer over the interface its network card's driver attaches
// (kext_ifnet.go): what bsd/net and bsd/netinet keep of an interface beyond what its driver
// sees, and what a program is told of it by ioctl, by sysctl and by the kernel's events and
// routing messages. On a machine with a card the interface (en0) is the machine's way out: the
// host's own interface is not named to the guests (outside.go), though what they send beyond
// the machine still goes by the host's sockets.
//
// What is kept is what the calls made of it here change: the interface's flags, metric and
// whether it takes BOOTP replies (IFEF_AUTOCONFIGURING), which protocols are attached to it,
// and its addresses of the Internet. Each request is answered as xnu's ifioctl and in_control
// answer it (bsd/net/if.c, bsd/netinet/in.c, a release behind), with the values a virtual Mac's
// en0 gives as measured on macOS 27.2 (of the VM's en0, by a probe of each request); a request
// of the interface that is not one of these stops and names itself.

// cardAddr4 is an address of the Internet on the interface (struct in_ifaddr): the address,
// its subnet's mask and where the subnet is sent to all.
type cardAddr4 struct {
	addr, mask, broad [4]byte
	routed            bool // its route to its subnet is made (IFA_ROUTE)
	seq               int  // when it was given, among the interface's addresses
}

func (a cardAddr4) subnet() [4]byte {
	var s [4]byte
	for i := range s {
		s[i] = a.addr[i] & a.mask[i]
	}
	return s
}

// hasCard says whether the machine has a network card, whether or not its driver has attached
// an interface yet: a virtual Mac run with --network has it from the start, before the kernel's
// drivers (the kext host, which starts when first asked) have found it on the bus.
func (m *Machine) hasCard() bool {
	if m.kext != nil && m.kext.pcie != nil {
		return m.kext.pcie.net != nil
	}
	_, bus := avpPCIeAt[m.cfg.OS["model"]]
	return m.cfg.Network && bus
}

// cardNamed is the card's interface that an ifreq's name (its first 16 bytes) names, if it is
// one that is attached.
func (m *Machine) cardNamed(name []byte) *kextIfnet {
	for _, i := range m.cardInterfaces {
		n := i.String()
		if i.attached && len(n) < 16 && len(name) > len(n) && string(name[:len(n)+1]) == n+"\x00" {
			return i
		}
	}
	return nil
}

// cardIndexed is the card's interface of that number, if it is attached.
func (m *Machine) cardIndexed(index uint32) *kextIfnet {
	for _, i := range m.cardInterfaces {
		if i.attached && i.index == index {
			return i
		}
	}
	return nil
}

// ifreqRequest says whether an ioctl request is one of an interface named by the struct it is
// given (struct ifreq, in6_ifreq and the like begin with the name): those of the group 'i'
// that are at least as large as a name, but SIOCGIFCONF (36) and SIOCIFGCLONERS (129), which name none.
func ifreqRequest(request uint32) bool {
	return request>>8&0xff == 'i' && request>>16&0x1fff >= 16 && request&0xff != 0x24 && request&0xff != 0x81
}

const (
	ifefAutoconfiguring = 0x00000001 // IFEF_AUTOCONFIGURING
	ifefAcceptRtadv     = 0x00000040 // IFEF_ACCEPT_RTADV
	ifefARPLL           = 0x00000800 // IFEF_ARPLL
	ifxfAllocKPI        = 0x00000040 // IFXF_ALLOC_KPI
	ifxfInbandWake      = 0x04000000 // IFXF_INBAND_WAKE_PKT_TAGGING

	iffCantChange = 0x0040 | 0x0400 | 0x0800 | 0x8000 | 0x0002 | 0x0008 | 0x0010 // IFF_CANTCHANGE: RUNNING, OACTIVE, SIMPLEX, MULTICAST, BROADCAST, LOOPBACK, POINTOPOINT

	kevInetSubclass   = 1 // KEV_INET_SUBCLASS
	kevInetNewAddr    = 1
	kevInetChanged    = 2
	kevInetDeleted    = 3
	kevDLSIFFlags     = 1  // KEV_DL_SIFFLAGS
	kevDLProtoAttach  = 14 // KEV_DL_PROTO_ATTACHED
	kevDLProtoDetach  = 15 // KEV_DL_PROTO_DETACHED
	ifnetFamilyEther  = 2  // IFNET_FAMILY_ETHERNET
	iftEther          = 6  // IFT_ETHER
	functionalWired   = 2  // IFRTYPE_FUNCTIONAL_WIRED
	pfInet, pfInet6   = 2, 30
	rtmNewAddr        = 0xc // RTM_NEWADDR
	rtmDelAddr        = 0xd // RTM_DELADDR
	rtmIfInfo         = 0xe // RTM_IFINFO
	rtfUp, rtfCloning = 0x1, 0x100
)

// linkAddress is the interface as a link (struct sockaddr_dl): its number, kind and name and
// its hardware address, which is shown to root and to Apple's own programs, and to others as
// 02:00:00:00:00:00, as the kernel's dlil_ifaddr_bytes has the Sandbox decide (measured: of the
// VM's en0, ifconfig as a user and a probe as root are shown it, a probe as a user not).
//
// limit(unmeasured): who is shown an Ethernet's hardware address is taken to be root and Apple's own programs, of which only ifconfig and an ad-hoc signed probe were measured; the Sandbox's rule (mac_system_check_info of net.link.addr) was not read
func (p *Process) linkAddress(i *kextIfnet) []byte {
	mac := i.lladdr
	if p != nil && p.uid != 0 && !p.platform && len(mac) == 6 {
		mac = []byte{2, 0, 0, 0, 0, 0}
	}
	sdl := []byte{0, 18, 0, 0, i.typ, byte(len(i.String())), byte(len(mac)), 0}
	le.PutUint16(sdl[2:], uint16(i.index))
	sdl = append(sdl, i.String()...)
	sdl = append(sdl, mac...)
	for len(sdl) < 20 {
		sdl = append(sdl, 0)
	}
	sdl[0] = byte(len(sdl))
	return sdl
}

// eflagsNow and xflagsNow are the interface's extended flags as the kernel has them: the
// driver's (IFEF_TXSTART), what the protocols set, and root's marks.
//
// limit(unmeasured): an interface a driver allocates by ifnet_allocate_extended is taken to have IFXF_ALLOC_KPI and IFXF_INBAND_WAKE_PKT_TAGGING, from xnu's source; the measured VM's en0 is a native Skywalk interface, which has only the second
func (p *Process) eflagsNow(i *kextIfnet) uint64 {
	return p.interfaceBits(i.String(), getEFlags, uint64(i.eflags))
}

func (p *Process) xflagsNow(i *kextIfnet) uint64 {
	return p.interfaceBits(i.String(), getXFlags, ifxfAllocKPI|ifxfInbandWake)
}

// cardIoctl answers a request of the card's interface by a datagram socket of either domain.
func (p *Process) cardIoctl(i *kextIfnet, six bool, request uint32, at uint64) int64 {
	const (
		setFlags, setAutoAddr, protoAttach, setARPLL   = 0x80206910, 0xc0206926, 0xc0206950, 0xc0206928
		deleteAddress                                  = 0x80206919
		autoconfStart6, autoconfStop6, llStop6         = 0xc1206984, 0xc1206985, 0xc1206983
		protoAttach6, protoDetach6, llStart6           = 0xc080696e, 0xc120696f, 0xc0806982
		getDstAddress, getLinkAddr, getDevMTU          = 0xc0206922, 0xc020699e, 0xc0206944
		getRouterMode6, getRouterMode, getAgents       = 0xc1206989, 0xc02069d1, 0xc02069a7
		getNexus, getLinkParams, getDesc, getLog       = 0xc06069c3, 0xc1006992, 0xc0946990, 0xc020699c
		getStartDelay, getDelegate, getQoSMode         = 0xc02069a4, 0xc020699d, 0xc02069b6
		getTimestamps, getLowPower, getMPKLog, getL4S  = 0xc02069ba, 0xc02069c7, 0xc02069ca, 0xc02069e4
		getRTRefCount, getLinkQuality, getState        = 0xc0206989, 0xc020698a, 0xc02069aa
		getGeneration, getFunctional, getType          = 0xc02069d9, 0xc02069ad, 0xc020699f
		getFlags, getMTU, getMetric, getCap            = 0xc0206911, 0xc0206933, 0xc0206917, 0xc020695b
		getAddress, getBroadcast, getMask              = 0xc0206921, 0xc0206923, 0xc0206925
		getTunnel, getTunnel6, getMedia, getStatus     = 0xc020693f, 0xc120693f, 0xc02c6948, 0xc331693d
		getMediaOld, getClat, getNat                   = 0xc02c6938, 0xc02469c9, 0xc06069c1
		getAddressFlags6, getNeighbours6, getLifetime6 = 0xc1206949, 0xc030694c, 0xc1206951
		addAddress                                     = 0x8040691a
	)
	value := at + 16
	root := p.uid == 0
	if _, marking := interfaceMarks[request]; marking {
		if !root {
			return -ePERM
		}
		which := i.String()
		if p.m.marks == nil {
			p.m.marks = map[string]map[uint32]bool{}
		}
		if p.m.marks[which] == nil {
			p.m.marks[which] = map[uint32]bool{}
		}
		p.m.marks[which][request] = p.u32(value) != 0
		return 0
	}
	for by, m := range interfaceMarks {
		if m.get == request {
			v := p.m.marks[i.String()][by]
			p.write(value, le32(uint32(truth(v))))
			return 0
		}
	}
	switch request {
	case getFlags:
		p.write(value, le16(i.flags))
	case setFlags:
		if !root {
			return -ePERM
		}
		p.m.setInterfaceFlags(p, i, le.Uint16(p.read(value, 2)))
	case getMTU:
		p.write(value, le32(i.mtu))
	case getMetric:
		p.write(value, le32(i.metric))
	case getCap:
		p.write(value, le32(i.caps, i.capsOn))
	case getEFlags:
		p.write(value, le64(p.eflagsNow(i)))
	case getXFlags:
		p.write(value, le64(p.xflagsNow(i)))
	case getType: // struct ifreq's ifr_type: its type, family and subfamily
		p.write(value, le32(uint32(i.typ), i.family, i.subtype))
	case getFunctional:
		// if_functional_type: an Ethernet that is not Wi-Fi, a cellular link or a companion's
		// is wired, as the VM's en0 says.
		if i.typ != iftEther || i.family != ifnetFamilyEther || i.subtype != 0 {
			p.unimplemented("the functional type of an interface that is not a plain Ethernet", []uint64{uint64(i.typ), uint64(i.family), uint64(i.subtype)})
			return -eNOSYS
		}
		p.write(value, le32(functionalWired))
	case getGeneration:
		// if_creation_generation_id, counted as interfaces are made: the loopback's is 1, as
		// measured, and the card's is its number, the interfaces between them that a Mac makes
		// of itself not being there (kext_ifnet.go).
		p.write(value, le64(uint64(i.index)))
	case getLinkQuality:
		p.write(value, le32(uint32(i.quality)))
	case getState: // struct if_interface_state: the link quality (an int8_t) and the availability are said, and it is there (availability 0)
		p.write(value, []byte{6, 0, byte(int8(i.quality)), 0})
	case getDelegate, getQoSMode, getTimestamps, getLowPower, getMPKLog, getL4S:
		p.write(value, le32(0))
	case getRouterMode:
		if six {
			return -eOPNOTSUPP
		}
		p.write(value, le32(0))
	case getRouterMode6:
		if !six {
			return -eOPNOTSUPP
		}
		p.write(value, le32(0))
	case getStartDelay:
		p.write(value, le64(0))
	case getLog:
		p.write(value, make([]byte, 16))
	case getDesc:
		p.write(value, make([]byte, 132))
	case getLinkParams:
		// struct if_linkparamsreq: no flags, the scheduler of what it sends (PKTSCHEDT_FQ_CODEL,
		// a driver that takes its packets from the kernel's queue having the kernel's),
		// and nothing else, as the VM's en0 says.
		// limit(unmeasured): the scheduler of an interface whose driver dequeues is taken from the VM's native one's, not measured of a driver like this one
		b := make([]byte, 240)
		le.PutUint32(b[4:], 8)
		p.write(value, b)
	case getAgents: // struct if_agentidsreq: none, there being no flowswitch (kext_ifnet.go)
		p.write(value, le32(0))
	case getNexus:
		return -eNXIO // no netif or flowswitch, as of the loopback, which has neither
	case getClat, getNat:
		return -eNOENT
	case getLinkAddr:
		sdl := p.linkAddress(i)
		mac := sdl[8+sdl[5] : 8+int(sdl[5])+int(sdl[6])]
		b := make([]byte, 16)
		b[0], b[1] = byte(len(mac)), 18
		copy(b[2:], mac)
		p.write(value, b)
	case getMedia, getMediaOld, getDevMTU, getStatus, getTunnel, getTunnel6:
		// the driver's, as ifioctl hands them to ifnet_ioctl
		return p.driverIoctl(i, request, at, six)
	case getAddress, getMask, getBroadcast, getDstAddress:
		if six {
			return -eINVAL
		}
		if request == getDstAddress {
			return -eINVAL // not a point-to-point interface (inctl_ifdstaddr)
		}
		if len(i.in4) == 0 {
			return -eADDRNOTAVAIL
		}
		a := i.in4[0]
		switch request {
		case getAddress:
			p.write(value, sockaddrIn(a.addr))
		case getBroadcast:
			p.write(value, sockaddrIn(a.broad))
		default:
			p.write(value, trimmedMask(a.mask))
		}
	case setAutoAddr, setARPLL:
		// SIOCAUTOADDR and SIOCARPIPLL (inctl_autoaddr, inctl_arpipll): whether it takes
		// BOOTP replies, and ARPs for link-local addresses, by the interface's flags; an
		// interface is not a router here (IFEF_IPV4_ROUTER), which refuses both
		if six {
			return p.cardIoctl6(i, request, at)
		}
		if !root {
			return -ePERM
		}
		bit := uint32(ifefAutoconfiguring)
		if request == setARPLL {
			bit = ifefARPLL
		}
		if p.u32(value) != 0 {
			i.eflags |= bit
		} else {
			i.eflags &^= bit
		}
	case protoAttach:
		if six {
			return p.cardIoctl6(i, request, at)
		}
		if !root {
			return -ePERM
		}
		return p.m.attachProtocol(p, i, pfInet)
	case deleteAddress:
		if six {
			return p.cardIoctl6(i, request, at)
		}
		if !root {
			return -ePERM
		}
		return p.m.deleteAddress4(p, i, p.read(value, 16))
	case addAddress:
		if six {
			return p.cardIoctl6(i, request, at)
		}
		if !root {
			return -ePERM
		}
		return p.m.addAddress4(p, i, p.read(value, 48))
	case autoconfStart6, autoconfStop6, llStop6, protoAttach6, protoDetach6, llStart6,
		getAddressFlags6, getNeighbours6, getLifetime6:
		if !six {
			return -eOPNOTSUPP
		}
		if !root && request != getAddressFlags6 && request != getNeighbours6 && request != getLifetime6 {
			return -ePERM
		}
		return p.cardIoctl6(i, request, at)
	case 0xc02869ae: // SIOCSIFNETSIGNATURE (struct if_nsreq): the network it is on, as root says, by family
		// limit(unmeasured): SIOCSIFNETSIGNATURE's errors are from xnu's source (ifnet_set_netsignature) and were not measured
		if !root {
			return -ePERM
		}
		b := p.read(at, 40)
		family, n := b[16], b[17]
		switch {
		case n > 20:
			return -eINVAL
		case family != pfInet && family != pfInet6:
			return -eINVAL
		case !i.protocols[uint32(family)]:
			// limit(divergence): the kernel keeps a family's signature once the family was ever attached (if_inetdata), here only while it is
			return -eNOMEM
		}
		if i.signatures == nil {
			i.signatures = map[byte][]byte{}
		}
		i.signatures[family] = slices.Clone(b[20 : 20+n])
		return 0
	case 0xc0206988: // SIOCGIFWAKEFLAGS: what its driver said wakes the machine (ifnet_set_wake_flags), none of the VM's en0 as measured on macOS 27.3
		p.write(value, le32(i.wake))
	case getRTRefCount:
		p.unimplemented("how many routes hold the card's interface (SIOCGIFGETRTREFCNT), which the routes here do not count", nil)
		return -eNOSYS
	default:
		p.unimplemented("an ioctl of the card's interface that is not modelled", []uint64{uint64(request)})
		return -eNOSYS
	}
	return 0
}

// cardIoctl6 answers the requests of the newer domain of the card's interface.
func (p *Process) cardIoctl6(i *kextIfnet, request uint32, at uint64) int64 {
	const (
		autoconfStart6, autoconfStop6, llStop6 = 0xc1206984, 0xc1206985, 0xc1206983
		protoAttach6, protoDetach6, llStart6   = 0xc080696e, 0xc120696f, 0xc0806982
		getAddressFlags6, getNeighbours6       = 0xc1206949, 0xc030694c
		getLifetime6                           = 0xc1206951
	)
	switch request {
	case autoconfStart6, autoconfStop6:
		// in6_autoconf: whether router advertisements are taken (IFEF_ACCEPT_RTADV)
		if request == autoconfStart6 {
			i.eflags |= ifefAcceptRtadv
		} else {
			i.eflags &^= ifefAcceptRtadv
		}
		return 0
	case llStop6:
		p.m.llStop(p, i)
		return 0
	case getNeighbours6:
		// SIOCGIFINFO_IN6 (struct in6_ondireq): what nd6_ifattach made of it when the
		// protocol was attached (EINVAL before), as the VM's en0 says it: the link's MTU
		// and the most, the base reachable time and one drawn of it (ND_COMPUTE_RTIME, drawn
		// once for all runs, as of the loopback), the retransmit timer, PERFORMNUD and DAD,
		// the recalculation timer not yet run, the hop limit, and no router heard from.
		if !i.protocols[pfInet6] {
			return -eINVAL
		}
		drawn := sha256.Sum256([]byte("ipswrun: how long a neighbour of the card's interface is taken to be there"))
		reachable := (512*(30000>>10) + le.Uint32(drawn[:])&(1024*(30000>>10))) / 1000
		p.write(at+16, append(le32(i.mtu, i.mtu, 30000, reachable, 1000, 0x201, 0), 64, 0, 0, 0))
		return 0
	case getAddressFlags6, getLifetime6:
		// SIOCGIFAFLAG_IN6 and SIOCGIFALIFETIME_IN6 (struct in6_ifreq): the address's flags, or
		// its lifetimes (struct in6_addrlifetime: when it expires and stops being preferred,
		// none for one that does not, and how long it is valid and preferred), as measured
		a := i.address6Asked(p.read(at+16, 28))
		if a == nil {
			return -eADDRNOTAVAIL
		}
		if request == getAddressFlags6 {
			p.write(at+16, le32(a.flags))
		} else {
			p.write(at+16, append(make([]byte, 16), le32(a.vltime, a.pltime)...))
		}
		return 0
	case llStart6:
		return p.m.llStart(p, i, p.read(at, 128))
	case protoAttach6:
		return p.m.attachProtocol(p, i, pfInet6)
	case protoDetach6:
		// in6_purgeif, then proto_unplumb
		p.m.purge6(p, i)
		return p.m.detachProtocol(p, i, pfInet6)
	}
	p.unimplemented("an ioctl of the newer domain of the card's interface that is not modelled", []uint64{uint64(request)})
	return -eNOSYS
}

// attachProtocol is in_domifattach and in6_domifattach: the protocol is plumbed (proto_plumb)
// if it is not yet, the event sockets told (KEV_DL_PROTO_ATTACHED, with how many protocols
// the interface then has), and the interface brought up, its driver told and the event sockets
// told so (dlil_handle_proto_attach: KEV_DL_SIFFLAGS), as measured of a feth interface; EEXIST
// if it is.
func (m *Machine) attachProtocol(p *Process, i *kextIfnet, family uint32) int64 {
	if i.protocols[family] {
		return -eEXIST
	}
	if i.protocols == nil {
		i.protocols = map[uint32]bool{}
	}
	i.protocols[family] = true
	data := append(i.netEventData(), le32(family, uint32(len(i.protocols)))...)
	p.interfaceEvent(i, kevDLSubclass, kevDLProtoAttach, data)
	m.protocolsChanged(p, i, iffUp)
	return 0
}

// detachProtocol is proto_unplumb: ENXIO of one that is not attached, which in6_control does
// not pass on. The last one detached takes the interface down (dlil_detach_protocol_internal),
// as measured of a feth interface.
func (m *Machine) detachProtocol(p *Process, i *kextIfnet, family uint32) int64 {
	if !i.protocols[family] {
		return 0
	}
	delete(i.protocols, family)
	data := append(i.netEventData(), le32(family, uint32(len(i.protocols)))...)
	p.interfaceEvent(i, kevDLSubclass, kevDLProtoDetach, data)
	if len(i.protocols) == 0 {
		m.protocolsChanged(p, i, 0)
	}
	return 0
}

// protocolsChanged is the interface's flag IFF_UP set as up says, its driver told (ifnet_ioctl of
// SIOCSIFFLAGS with nothing, whatever it says), and the event sockets told (KEV_DL_SIFFLAGS).
func (m *Machine) protocolsChanged(p *Process, i *kextIfnet, up uint16) {
	m.kext.ifnetSetFlags(i, up, iffUp)
	p.driverIoctlNothing(i, 0x80206910)
	p.interfaceEvent(i, kevDLSubclass, kevDLSIFFlags, i.netEventData())
}

// setInterfaceFlags is SIOCSIFFLAGS: the flags but those that cannot change (ifnet_set_flags,
// which brings the interface up or down as if_updown does and tells the routing sockets), the
// driver told, and the event sockets told (KEV_DL_SIFFLAGS) whatever it said.
func (m *Machine) setInterfaceFlags(p *Process, i *kextIfnet, want uint16) {
	m.kext.ifnetSetFlags(i, want, ^uint16(iffCantChange))
	b := make([]byte, 32)
	copy(b, i.String())
	le.PutUint16(b[16:], want)
	p.driverIoctlBytes(i, 0x80206910, b)
	p.interfaceEvent(i, kevDLSubclass, kevDLSIFFlags, i.netEventData())
	i.changed = p.m.clock.wall()
}

// ifnetSetFlags is ifnet_set_flags: if IFF_UP changes, if_updown, which tells the routing
// sockets of the interface (rt_ifmsg).
func (k *kextHost) ifnetSetFlags(i *kextIfnet, flags, mask uint16) {
	was := i.flags
	i.flags = flags&mask | i.flags&^mask
	if mask&iffUp != 0 && (was^flags)&iffUp != 0 && i.attached {
		i.changed = k.m.clock.wall()
		if p := k.anyProcess(); p != nil {
			p.routeMessage(0, p.interfaceMessage(i, false, false))
		}
	}
}

// driverIoctl hands a request of a struct the size its number says to the interface's driver
// (ifnet_ioctl with the socket's domain), as ifioctl does, and gives back what it wrote of it.
func (p *Process) driverIoctl(i *kextIfnet, request uint32, at uint64, six bool) int64 {
	size := uint64(request >> 16 & 0x1fff)
	b := append([]byte(nil), p.read(at, size)...)
	errno := p.driverIoctlBytes(i, request, b)
	if errno == 0 {
		p.write(at, b)
	}
	return -int64(errno)
}

// driverIoctlBytes calls the driver's ioctl with a copy of b in the kernel's memory, for p, and
// copies back what it left there; it returns the driver's errno, EOPNOTSUPP for one that has no
// ioctl and EJUSTRETURN as done.
func (p *Process) driverIoctlBytes(i *kextIfnet, request uint32, b []byte) uint64 {
	k := p.m.kext
	if i.ioctl == 0 {
		return eOPNOTSUPP
	}
	at := k.ifnetAddress(i)
	buf := k.mallocZero(uint64(len(b)))
	defer k.free(buf)
	k.write(buf, b)
	restore := k.callingAs(p)
	code := k.call(i.ioctl, at, uint64(request), buf) & 0xFFFFFFFF
	restore()
	copy(b, k.read(buf, uint64(len(b))))
	switch code {
	case eNOTSUP:
		code = eOPNOTSUPP
	case eJUSTRETURN:
		code = 0
	}
	return code
}

// driverIoctlNothing calls the driver's ioctl of the request with no argument, for p, as the
// kernel does to tell it of its flags; what it says is not looked at.
func (p *Process) driverIoctlNothing(i *kextIfnet, request uint32) {
	k := p.m.kext
	if i.ioctl == 0 {
		return
	}
	restore := k.callingAs(p)
	k.call(i.ioctl, k.ifnetAddress(i), uint64(request), 0)
	restore()
}

// ifnetAddress is where the interface is, as its driver knows it.
func (k *kextHost) ifnetAddress(i *kextIfnet) uint64 {
	for at, j := range k.ifnets {
		if j == i {
			return at
		}
	}
	stopf("kext host: an interface the host has no address of")
	return 0
}

func sockaddrIn(a [4]byte) []byte {
	return append([]byte{16, 2, 0, 0, a[0], a[1], a[2], a[3]}, make([]byte, 8)...)
}

// trimmedMask is a mask as the kernel keeps it (in_socktrim): its length is up to its last
// byte that is not zero, as SIOCGIFNETMASK and the routing messages give it.
func trimmedMask(mask [4]byte) []byte {
	n := 4
	for n > 0 && mask[n-1] == 0 {
		n--
	}
	b := make([]byte, 16)
	b[0], b[1] = byte(4+n), 2
	copy(b[4:], mask[:])
	return b
}

// addAddress4 is SIOCAIFADDR of the card's interface (struct in_aliasreq: the name, the
// address, where it sends to all and the mask), as in_control and inctl_ifaddr do it of an
// interface with one address at most: a new one is made (and the protocol attached, as
// in_domifattach does), the one there is changed, the interface's route to its subnet made
// (rtinit), and the event sockets told (KEV_INET_NEW_ADDR or KEV_INET_CHANGED_ADDR). A second
// address beside the first stops.
// limit(divergence): the interface does not join the all-hosts group (224.0.0.1) when given an address, nor tell the driver or ARP of it (ifnet_ioctl of SIOCSIFADDR by PF_INET)
func (m *Machine) addAddress4(p *Process, i *kextIfnet, r []byte) int64 {
	address, broad, mask := r[0:16], r[16:32], r[32:48]
	if address[1] != domainInternet {
		return -eINVAL
	}
	a := [4]byte(address[4:8])
	if a[0] >= 224 || a == [4]byte{} || a == [4]byte{255, 255, 255, 255} {
		return -eINVAL
	}
	isNew := len(i.in4) == 0
	if !isNew && i.in4[0].addr != a {
		p.unimplemented("a second address of the Internet on the card's interface", nil)
		return -eNOSYS
	}
	var ia cardAddr4
	if !isNew {
		// in_ifscrub and in_ifinit: the route goes, and the address as it was is told gone.
		ia = i.in4[0]
		if ia.routed {
			p.m.removeInterfaceRoute(p, i, ia)
		}
		p.routeMessage(domainInternet, p.addressMessage(i, ia, rtmDelAddr, true))
	} else {
		if !i.protocols[pfInet] {
			m.attachProtocol(p, i, pfInet)
		}
	}
	ia.addr = a
	if mask[0] != 0 {
		ia.mask = [4]byte(mask[4:8])
	} else if ia.mask == [4]byte{} {
		ia.mask = classfulMask(a)
	}
	if i.flags&iffBroadcast != 0 {
		var b [4]byte
		for k := range b {
			b[k] = a[k]&ia.mask[k] | ^ia.mask[k]
		}
		ia.broad = b
		if broad[1] == domainInternet {
			ia.broad = [4]byte(broad[4:8])
		}
	}
	ia.routed = false
	if !isNew {
		i.in4 = i.in4[1:]
	} else {
		i.addrSeq++
		ia.seq = i.addrSeq
	}
	i.in4 = append(i.in4, ia)
	p.routeMessage(domainInternet, p.addressMessage(i, ia, rtmNewAddr, true))
	i.in4[len(i.in4)-1].routed = p.m.addInterfaceRoute(p, i, ia)
	code := uint32(kevInetNewAddr)
	if !isNew {
		code = kevInetChanged
	}
	p.interfaceEvent(i, kevInetSubclass, code, inetEventData(i, ia))
	return 0
}

// deleteAddress4 is SIOCDIFADDR: the address named, or the interface's first where what is
// named is not of the Internet; EADDRNOTAVAIL with none. Its route goes, the routing sockets
// and the event sockets are told (KEV_INET_ADDR_DELETED).
func (m *Machine) deleteAddress4(p *Process, i *kextIfnet, addr []byte) int64 {
	n := -1
	for k, a := range i.in4 {
		if addr[1] != domainInternet || a.addr == [4]byte(addr[4:8]) {
			n = k
			break
		}
	}
	if n < 0 {
		return -eADDRNOTAVAIL
	}
	ia := i.in4[n]
	i.in4 = append(i.in4[:n:n], i.in4[n+1:]...)
	if ia.routed {
		p.m.removeInterfaceRoute(p, i, ia)
	}
	p.routeMessage(domainInternet, p.addressMessage(i, ia, rtmDelAddr, true))
	p.interfaceEvent(i, kevInetSubclass, kevInetDeleted, inetEventData(i, ia))
	return 0
}

// classfulMask is the mask of the address's class, which in_ifinit takes for none.
func classfulMask(a [4]byte) [4]byte {
	switch {
	case a[0] < 128:
		return [4]byte{255}
	case a[0] < 192:
		return [4]byte{255, 255}
	}
	return [4]byte{255, 255, 255}
}

// inetEventData is struct kev_in_data of an address of the interface: the interface, the
// address, its net and mask (by its class, within the subnet's), its subnet and mask, where its
// net is sent to all, and its other end, which of a broadcast interface is where its subnet is
// sent to all (ia_broadaddr is ia_dstaddr), as measured of a feth interface.
func inetEventData(i *kextIfnet, a cardAddr4) []byte {
	be := func(b [4]byte) uint32 { return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) }
	addr, sub := be(a.addr), be(a.mask)
	netmask := be(classfulMask(a.addr)) & sub
	netBroadcast := addr&netmask | ^netmask
	d := append(i.netEventData(), a.addr[:]...)
	d = append(d, le32(addr&netmask, netmask, addr&sub, sub)...)
	d = append(d, byte(netBroadcast>>24), byte(netBroadcast>>16), byte(netBroadcast>>8), byte(netBroadcast))
	return append(d, a.broad[:]...)
}

// interfaceMessage is the interface's if_msghdr (RTM_IFINFO), or its if_msghdr2 for the newer
// list: with its link address as NET_RT_IFLIST gives it, and without as rt_ifmsg tells the
// routing sockets it came up or went down (112 bytes and no addresses, as measured of feth).
// limit(divergence): what the card's interface has sent and received is not counted, and its queue's length and drops are said as none
func (p *Process) interfaceMessage(i *kextIfnet, newer, withLink bool) []byte {
	var sdl []byte
	addrs := uint32(0)
	if withLink {
		sdl, addrs = p.linkAddress(i), 0x10
	}
	changed := i.changed
	if changed.IsZero() {
		changed = p.m.clock.wall()
	}
	data := []byte{i.typ, 0, 0, i.addrlen, i.hdrlen, 0, 0, 0}
	data = append(data, le32(i.mtu, i.metric)...)
	var m []byte
	if newer {
		m = append(le16(0), 5, 18)
		m = append(m, le32(addrs, uint32(i.flags))...)
		m = append(m, le16(uint16(i.index), 0)...)
		m = append(m, le32(0, uint32(i.sndqMax()), 0, 0)...) // ifm_snd_len, ifm_snd_maxlen, ifm_snd_drops, ifm_timer
		data = append(data, le64(i.baudrate)...)
		data = append(data, make([]byte, 11*8+8)...)
	} else {
		m = append(le16(0), 5, rtmIfInfo)
		m = append(m, le32(addrs, uint32(i.flags))...)
		m = append(m, le16(uint16(i.index), 0)...)
		data = append(data, le32(uint32(min(i.baudrate, 0xffffffff)))...)
		data = append(data, make([]byte, 11*4+8)...)
	}
	data = append(data, le32(uint32(changed.Unix()), uint32(changed.Nanosecond()/1000))...)
	if !newer {
		data = append(data, le32(0, i.offload, 0, 0)...)
	}
	m = append(m, data...)
	m = append(m, sdl...)
	le.PutUint16(m, uint16(len(m)))
	return m
}

// sndqMax is the most its send queue holds, as the kernel makes it for a driver that does not
// say (IFCQ_MAXLEN of if_sndq_maxlen, 128), as the VM's en0 says.
func (i *kextIfnet) sndqMax() int { return 128 }

// addressMessage is an ifa_msghdr of an address of the interface: of RTM_NEWADDR or
// RTM_DELADDR to the routing sockets, with the interface as a link, or of NET_RT_IFLIST
// without it; then its mask, the address and where it sends to all. Its flags are those of
// the interface's addresses on an Ethernet (RTF_CLONING) and IFA_ROUTE once its route is made,
// as measured of a feth interface given an address and having it taken away, and of the VM's
// en0 listed.
func (p *Process) addressMessage(i *kextIfnet, a cardAddr4, kind byte, withLink bool) []byte {
	m := append(le16(0), 5, kind)
	flags := uint32(rtfCloning)
	if a.routed {
		flags |= rtfUp
	}
	addrs := uint32(0x4 | 0x20 | 0x80)
	if withLink {
		addrs |= 0x10
	}
	m = append(m, le32(addrs, flags)...)
	m = append(m, le16(uint16(i.index), 0)...)
	m = append(m, le32(i.metric)...)
	mask := trimmedMask(a.mask)
	m = append(m, mask[:roundup4(int(mask[0]))]...)
	if withLink {
		m = append(m, (*Process)(nil).linkAddress(i)...)
	}
	m = append(m, sockaddrIn(a.addr)...)
	m = append(m, sockaddrIn(a.broad)...)
	le.PutUint16(m, uint16(len(m)))
	return m
}

func roundup4(n int) int {
	if n == 0 {
		return 4
	}
	return (n + 3) &^ 3
}

// cardList is the card's interface in NET_RT_IFLIST or NET_RT_IFLIST2 of a family (0 for all).
// Its addresses are in the order they were given, and the groups it listens to follow, in the
// newer list.
func (p *Process) cardList(i *kextIfnet, family int32, newer bool) []byte {
	list := p.interfaceMessage(i, newer, true)
	for seq := 1; seq <= i.addrSeq; seq++ {
		for _, a := range i.in4 {
			if a.seq == seq && (family == 0 || family == domainInternet) {
				list = append(list, p.addressMessage(i, a, rtmNewAddr, false)...)
			}
		}
		for _, a := range i.in6 {
			if a.seq == seq && (family == 0 || family == pfInet6) {
				list = append(list, p.cardList6(i, a)...)
			}
		}
	}
	if newer {
		list = append(list, p.cardGroupList(i, family)...)
	}
	return list
}

// cardConf is the card's interface in SIOCGIFCONF: its link, then its addresses.
func (p *Process) cardConf(i *kextIfnet) [][]byte {
	var name [16]byte
	copy(name[:], i.String())
	out := [][]byte{append(name[:], p.linkAddress(i)...)}
	for seq := 1; seq <= i.addrSeq; seq++ {
		for _, a := range i.in4 {
			if a.seq == seq {
				out = append(out, append(name[:], sockaddrIn(a.addr)...))
			}
		}
		for _, a := range i.in6 {
			if a.seq == seq {
				out = append(out, append(name[:], sockaddrIn6(a.addr, i.index)...))
			}
		}
	}
	return out
}

// interfaceEvent is a kernel event of the interface, which counts its generation up as
// dlil_post_complete_msg does.
// limit(unmeasured): every event told of the card's interface is taken to count its generation up; the VM's en0 says 18 after boot, which was not reproduced
func (p *Process) interfaceEvent(i *kextIfnet, subclass, code uint32, data []byte) {
	i.generation++
	p.kernelEvent(kevNetworkClass, subclass, code, data)
}

// necpCardDetails is what NECP says of the card's interface (struct necp_interface_details,
// necp_client_copy_interface): its name, number, generation and kind; its driver's start, its
// multicast and whether a default route is scoped to it; its MTU; its network signatures; its
// mask and broadcast address; no segmentation offload or checksums, which the kext does not
// offer; and its link quality last, as measured of the VM's en0 and a feth interface.
// limit(unmeasured): the details' last byte, past l4s_mode and not in xnu's source, is taken to be the link quality (the VM's en0 and lo0 say 100, a feth -1)
func (p *Process) necpCardDetails(i *kextIfnet) []byte {
	var b [necpIfDetailsSize]byte
	copy(b[:24], i.String())
	le.PutUint32(b[24:], i.index)
	le.PutUint32(b[28:], i.generation)
	le.PutUint32(b[32:], functionalWired)
	flags := uint32(0)
	if i.start != 0 {
		flags |= necpIfFlagTxStart
	}
	if i.flags&iffMulticast != 0 {
		flags |= necpIfFlagSupportsMulticast
	}
	for _, r := range p.m.routes4 {
		if r.dst == ([4]byte{}) && r.mask == ([4]byte{}) && r.ifp == i {
			flags |= necpIfFlagIPv4Routable
		}
	}
	for _, a := range i.in4 {
		flags |= necpIfFlagHasNetmask
		copy(b[92:96], a.mask[:])
		if i.flags&iffBroadcast != 0 {
			flags |= necpIfFlagHasBroadcast
			copy(b[96:100], a.broad[:])
		}
	}
	le.PutUint32(b[40:], flags)
	le.PutUint32(b[44:], i.mtu)
	for at, family := range map[int]byte{48: pfInet, 69: pfInet6} {
		sig := i.signatures[family]
		copy(b[at:at+20], sig)
		b[at+20] = byte(len(sig))
	}
	b[115] = byte(int8(i.quality))
	return b[:]
}
