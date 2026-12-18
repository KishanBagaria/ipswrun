package emulator

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
)

// The machine's network interfaces, as the kernel lists them to a program that asks by sysctl
// {CTL_NET, PF_ROUTE, 0, family, NET_RT_IFLIST or NET_RT_IFLIST2, index}: what getifaddrs,
// if_nametoindex and ifconfig read. There is one, the loopback (lo0, the interface 1), with the
// three addresses a Mac that has just started has on it (127.0.0.1, ::1 and fe80::1), as
// measured on macOS 27.2 in a machine just started and on macOS 27.2.1
// (tests/kernel/sockets/ifaces.c). The messages are those bytes, but for what counts:
//
// How many packets and bytes have passed is said as none, nothing here counting packets, where
// a Mac's loopback has carried some by the time a program can ask. When the interface last
// changed is the second after the one the machine came up in, as measured of the machine just
// started, and whole.
//
// The groups the interface listens to (NET_RT_IFLIST2 only) are the five the kernel joins by
// itself, the same on both machines measured; the two of mDNSResponder (224.0.0.251 and
// ff02::fb), which a Mac has once that has started, are not there, nothing here having joined.
//
// As measured: a family other than 0 leaves out the addresses of the other families, and one
// that no address has leaves the interface alone; an interface there is not is nothing, in no
// bytes; the third number is not looked at; with no room for all of it, it is ENOMEM with
// nothing written and a length of 0; other than six numbers is EINVAL (five and seven were
// measured), and to write is EPERM (as a user; as root it was not measured, and stops).

const (
	netRouteList  = 3 // NET_RT_IFLIST
	netRouteList2 = 6 // NET_RT_IFLIST2
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

const loopbackName = "14120100 18030000 6c6f3000 00000000 00000000" // a sockaddr_dl: the interface 1, of the loopback's kind, "lo0"

var (
	// An if_msghdr and its if_data, and an if_msghdr2 and its if_data64, with nothing counted
	// and no time yet.
	loopbackInterface  = unhex("8400050e 10000000 49800000 01000000 18000000 04000000 00400000" + strings.Repeat("00", 72) + "ff009002 00000000 00000000" + loopbackName)
	loopbackInterface2 = unhex("b4000512 10000000 49800000 01000000 00000000 00010000 00000000 00000000 18000000 04000000 00400000" + strings.Repeat("00", 116) + loopbackName)
	// Its addresses, each an ifa_msghdr with the mask, the address and the address again.
	loopbackAddress4 = unhex("3c00050c a4000000 01000000 01000000 00000000 05020000 ff000000 10020000 7f000001 00000000 00000000 10020000 7f000001 00000000 00000000")
	loopbackAddress6 = [][]byte{
		unhex("6800050c a4000000 01000000 01000000 00000000 1c1e0000 00000000 ffffffff ffffffff ffffffff ffffffff 00000000 1c1e0000 00000000 00000000 00000000 00000000 00000001 00000000 1c1e0000 00000000 00000000 00000000 00000000 00000001 00000000"),
		unhex("5000050c a4000000 00010000 01000000 00000000 1c1e0000 00000000 ffffffff ffffffff 00000000 00000000 00000000 1c1e0000 00000000 fe800001 00000000 00000000 00000001 00000000 00000000"),
	}
	// The groups it listens to, each an ifma_msghdr2 with the interface's name and the group,
	// those of the newer domain with the interface's number in them as the kernel keeps it.
	loopbackGroup   = "30000000 00000000 01000000 01000000" + loopbackName
	loopbackGroups6 = [][]byte{
		unhex("44000513" + loopbackGroup + "1c1e0000 00000000 ff020001 00000000 00000002 ffb44ca8 00000000"),
		unhex("44000513" + loopbackGroup + "1c1e0000 00000000 ff010001 00000000 00000000 00000001 00000000"),
		unhex("44000513" + loopbackGroup + "1c1e0000 00000000 ff020001 00000000 00000000 00000001 00000000"),
		unhex("44000513" + loopbackGroup + "1c1e0000 00000000 ff020001 00000000 00000001 ff000001 00000000"),
	}
	loopbackGroup4 = unhex("38000513" + loopbackGroup + "10020000 e0000001 00000000 00000000")
)

// sysctlInterfaces answers the list of interfaces, in the older messages or the newer.
func (p *Process) sysctlInterfaces(mib []int32, oldp, oldlenp, newp uint64, a []uint64) int64 {
	switch {
	case len(mib) != 6:
		return -eINVAL
	case newp != 0 && p.uid != 0:
		return -ePERM
	case newp != 0:
		p.unimplemented("sysctl of the list of network interfaces written to as root", a)
		return -eNOSYS
	}
	family, newer, index := mib[3], mib[4] == netRouteList2, mib[5]
	var list []byte
	if index == 0 || index == 1 {
		changed := uint32(p.m.clock.reportedBoot().Unix() + 1)
		if newer {
			list = append(list, loopbackInterface2...)
			le.PutUint32(list[152:], changed)
		} else {
			list = append(list, loopbackInterface...)
			le.PutUint32(list[88:], changed)
		}
		if family == 0 || family == domainInternet {
			list = append(list, loopbackAddress4...)
		}
		if family == 0 || family == domainSix {
			for _, address := range loopbackAddress6 {
				list = append(list, address...)
			}
		}
		if newer && (family == 0 || family == domainSix) {
			for _, group := range loopbackGroups6 {
				list = append(list, group...)
			}
		}
		if newer && (family == 0 || family == domainInternet) {
			list = append(list, loopbackGroup4...)
		}
	}
	for _, i := range p.m.cardInterfaces {
		if i.attached && (index == 0 || uint32(index) == i.index) {
			list = append(list, p.cardList(i, family, newer)...)
		}
	}
	if o := p.m.outside(); o != nil && o.card == nil && (index == 0 || uint32(index) == o.index) {
		// The host's way out, as the host's kernel lists it (a Mac's; on another host it is not
		// in the list), without its hardware address.
		list = append(list, hostInterfaceList(int(family), newer, int(o.index))...)
	}
	switch {
	case oldlenp == 0:
		return 0
	case oldp == 0:
		p.write(oldlenp, le64(uint64(len(list))))
		return 0
	case le.Uint64(p.read(oldlenp, 8)) < uint64(len(list)):
		p.write(oldlenp, le64(0))
		return -eNOMEM
	}
	p.write(oldp, list)
	p.write(oldlenp, le64(uint64(len(list))))
	return 0
}

const (
	getConstrained, getExpensive, getUltra = 0xc02069cc, 0xc02069a0, 0xc02069da
	getEFlags, getXFlags, getZero4_b7      = 0xc020698e, 0xc02069ce, 0xc02069b7
)

// The marks root puts on an interface, as configd does to those it sets up: by which
// request, where the interface then says it (a request of its own, and a bit of its flags).
type interfaceMark struct {
	get, flags uint32
	bit        uint64
}

var interfaceMarks = map[uint32]interfaceMark{
	0xc02069cd: {getConstrained, getXFlags, 0x200},   // SIOCSIFCONSTRAINED
	0xc02069b5: {getZero4_b7, getEFlags, 0x40000000}, // SIOCSQOSMARKINGENABLED
	0xc02069a1: {getExpensive, getEFlags, 0x4000},    // SIOCSIFEXPENSIVE
	0xc02069db: {getUltra, getXFlags, 0x8000},        // SIOCSIFULTRACONSTRAINED
}

func (p *Process) interfaceBits(which string, request uint32, flags uint64) uint64 { // an interface's flags with root's marks
	for by, m := range interfaceMarks {
		if v, ok := p.m.marks[which][by]; ok && m.flags == request {
			flags = flags&^m.bit | uint64(truth(v))*m.bit
		}
	}
	return flags
}

// interfaceIoctl is what a datagram socket of the Internet is asked of an interface by its
// name, of what the release's ifconfig asks and a little more, as measured on macOS 27.2.1 of
// the loopback (scratchpad probe io.c, and tests/kernel/sockets/ifaces.c). False is a request
// that is not of these. A name there is no interface of, the empty one too, is ENXIO whatever
// is asked. Of lo0:
//
//   - its flags (SIOCGIFFLAGS), the most it sends (SIOCGIFMTU), its metric (SIOCGIFMETRIC, 0),
//     whether it is constrained (SIOCGIFCONSTRAINED, no, until root marks it) and what it can
//     do and does
//     (SIOCGIFCAP), of a socket of either domain;
//   - its address and mask (SIOCGIFADDR, SIOCGIFNETMASK) of a socket of the older domain, the
//     mask as the kernel keeps it, cut short; of the newer, EINVAL, as its broadcast address
//     (SIOCGIFBRDADDR) is of both;
//   - what a tunnel, a medium or a driver would say (SIOCGIFPSRCADDR in both its sizes,
//     SIOCGIFXMEDIA, SIOCGIFSTATUS): EOPNOTSUPP; an address or prefix to translate by
//     (SIOCGIFCLAT46ADDR, SIOCGIFNAT64PREFIX): ENOENT;
//   - of a socket of the newer domain, the flags of one of its addresses (SIOCGIFAFLAG_IN6):
//     none of ::1 and of fe80::1 with the interface's number as its scope, for how long each
//     is its (SIOCGIFALIFETIME_IN6: for good), and EADDRNOTAVAIL of an address it has not; and how it finds its neighbours (SIOCGIFINFO_IN6). Of the older
//     domain both are EOPNOTSUPP.
//
// From the source, not measured: how long a neighbour is taken to be there (the fourth number
// of SIOCGIFINFO_IN6), which the kernel draws when the interface comes up (ND_COMPUTE_RTIME
// in bsd/netinet6/nd6.h: between 14 and 44 seconds of a base of 30) and which was 43 on the
// Mac measured; here it is drawn once for all runs. fe80::1 given with another scope stops.
func (p *Process) interfaceIoctl(six bool, request uint32, at uint64) (int64, bool) {
	const (
		getFlags, getMTU, getMetric, getCap            = 0xc0206911, 0xc0206933, 0xc0206917, 0xc020695b
		getAddress, getBroadcast, getMask              = 0xc0206921, 0xc0206923, 0xc0206925
		getTunnel, getTunnel6, getMedia, getStatus     = 0xc020693f, 0xc120693f, 0xc02c6948, 0xc331693d
		getClat, getNat                                = 0xc02469c9, 0xc06069c1
		getAddressFlags6, getNeighbours6, getLifetime6 = 0xc1206949, 0xc030694c, 0xc1206951

		// Measured on macOS 27.2.1 against lo0 (and non-existent interface -> ENXIO), used by
		// bootpd, tcpdump, rpcsvchost, and iOS ifconfig.
		addAddress                                   = 0x8040691a // SIOCAIFADDR: struct ifaliasreq
		getIfConf                                    = 0xc00c6924 // SIOCGIFCONF: packed struct ifconf {int32 len; uint64 buf}
		createIf                                     = 0xc0206978 // SIOCIFCREATE: EPERM for non-root before interface lookup
		getMediaOld, getOpNotSupp44                  = 0xc02c6938, 0xc0206944
		getNoSuchC3                                  = 0xc06069c3
		getIfType, getLinkState                      = 0xc020699f, 0xc02069aa
		getFuncType, getVal64                        = 0xc02069d9, 0xc020698a
		getUse                                       = 0xc02069ad // SIOCGIFFUNCTIONALTYPE: what it is used for, the loopback's being 1 (to loop back), as measured
		getZero4_89, getZero4_9d, getZero4_a7        = 0xc0206989, 0xc020699d, 0xc02069a7
		getZero4_b6, getZero4_ba, getZero4_c7        = 0xc02069b6, 0xc02069ba, 0xc02069c7
		getZero4_ca, getZero4_e4, getZero4_v4Only    = 0xc02069ca, 0xc02069e4, 0xc02069d1
		getZero8_a4, getZero16_9c                    = 0xc02069a4, 0xc020699c
		getZero132_90, getZero96_92, getZero4_v6Only = 0xc0946990, 0xc1006992, 0xc1206989
	)
	if request == getIfConf {
		return p.ifconfIoctl(at), true
	}
	if request == 0xc01069b2 { // SIOCSIFORDER
		return p.interfaceOrder(at), true
	}
	if request == createIf {
		if p.uid != 0 {
			return -ePERM, true
		}
		return 0, false // root not measured; fall through to unimplemented stop
	}
	if ifreqRequest(request) && request != setDefault6 && request != getDefault6 {
		if i := p.m.cardNamed(p.read(at, 16)); i != nil {
			return p.cardIoctl(i, six, request, at), true
		}
	}
	if request == addAddress {
		return p.addAddressIoctl(six, at)
	}
	marked := func(which string, request uint32) (set, is bool) { // root's mark that a request reads, if it reads one
		for by, m := range interfaceMarks {
			if v, ok := p.m.marks[which][by]; ok && m.get == request {
				return true, v
			}
		}
		return false, false
	}
	if request == setDefault6 || request == getDefault6 {
		return p.defaultInterface(six, request == setDefault6, at), true
	}
	_, marking := interfaceMarks[request]
	switch {
	case marking:
	default:
		switch request {
		case getExpensive, getUltra, getFlags, getMTU, getMetric, getConstrained, getCap, getAddress, getBroadcast, getMask,
			getTunnel, getTunnel6, getMedia, getStatus, getClat, getNat, getAddressFlags6, getNeighbours6, getLifetime6,
			getMediaOld, getOpNotSupp44, getNoSuchC3, getEFlags, getIfType, getLinkState, getXFlags, getFuncType, getVal64, getUse,
			getZero4_89, getZero4_9d, getZero4_a7, getZero4_b6, getZero4_b7, getZero4_ba, getZero4_c7, getZero4_ca, getZero4_e4, getZero4_v4Only,
			getZero8_a4, getZero16_9c, getZero132_90, getZero96_92, getZero4_v6Only:
		default:
			return 0, false
		}
	}
	name := p.read(at, 16)
	o := p.m.outside()
	outside := o != nil && len(o.name) < 16 && string(name[:len(o.name)+1]) == o.name+"\x00"
	if marking {
		// Marking an interface (SIOCSIFCONSTRAINED, SIOCSQOSMARKINGENABLED, SIOCSIFEXPENSIVE,
		// SIOCSIFULTRACONSTRAINED), as measured on
		// macOS 27.2.1 and, as root, in a virtual Mac, of the loopback and of an Ethernet: no
		// interface of the name is ENXIO, to anyone; a user is refused (EPERM); and root's
		// mark, any value that is not 0, is what the interface then says of itself and a bit of
		// its flags, of a socket of either domain. The mark is the machine's own: the host's
		// interface is not told.
		which := "lo0"
		switch {
		case outside:
			which = o.name
		case string(name[:4]) != "lo0\x00":
			return -eNXIO, true
		}
		if p.uid != 0 {
			return -ePERM, true
		}
		if p.m.marks == nil {
			p.m.marks = map[string]map[uint32]bool{}
		}
		if p.m.marks[which] == nil {
			p.m.marks[which] = map[uint32]bool{}
		}
		p.m.marks[which][request] = p.u32(at+16) != 0
		return 0, true
	}
	if outside {
		// The host's way out: what the host's kernel says of it, for the requests that hold no
		// pointer, and for its media with a list of the emulator's own.
		size := uint64(request >> 16 & 0x1fff)
		asked := append([]byte(nil), p.read(at, size)...)
		var errno int64
		var said bool
		// withList asks a request that has a list: how many it has room for is at count, where
		// it is at where, and each is so many bytes.
		withList := func(count, where int, each uint32) {
			room, list := min(le.Uint32(asked[count:]), 256), le.Uint64(asked[where:])
			mine := make([]byte, each*room+each)
			le.PutUint32(asked[count:], room)
			if errno, said = hostInterfaceIoctl(six, request, asked, mine, where); said && errno == 0 {
				if list != 0 {
					p.write(list, mine[:each*min(room, le.Uint32(asked[count:]))])
				}
				le.PutUint64(asked[where:], list)
			}
		}
		switch request {
		case getMedia, getMediaOld: // struct ifmediareq, packed to four bytes
			withList(32, 36, 4)
		case getZero4_a7: // SIOCGIFAGENTIDS, struct if_agentidsreq
			withList(16, 24, 16)
		default: // every other request of those known holds no pointer, by the kernel's headers
			errno, said = hostInterfaceIoctl(six, request, asked, nil, 0)
		}
		if !said {
			p.unimplemented("ioctl of the interface beyond the machine that the host is not asked", []uint64{uint64(request)})
			return -eNOSYS, true
		}
		if errno == 0 { // root's marks here (see marks)
			if set, is := marked(o.name, request); set {
				le.PutUint32(asked[16:], uint32(truth(is)))
			}
			if request == getXFlags || request == getEFlags {
				le.PutUint64(asked[16:], p.interfaceBits(o.name, request, le.Uint64(asked[16:])))
			}
		}
		if errno == 0 {
			p.write(at, asked)
		}
		return errno, true
	}
	if string(name[:4]) != "lo0\x00" {
		return -eNXIO, true
	}
	value := at + 16
	switch request {
	case getFlags:
		p.write(value, le16(0x8049))
	case getMTU:
		p.write(value, le32(16384))
	case getConstrained, getZero4_b7, getExpensive, getUltra:
		_, is := marked("lo0", request)
		p.write(value, le32(uint32(truth(is))))
	case getMetric,
		getZero4_89, getZero4_9d, getZero4_a7, getZero4_b6, getZero4_ba, getZero4_c7, getZero4_ca, getZero4_e4:
		p.write(value, le32(0))
	case getZero4_v4Only:
		if six {
			return -eOPNOTSUPP, true
		}
		p.write(value, le32(0))
	case getZero4_v6Only:
		if !six {
			return -eOPNOTSUPP, true
		}
		p.write(value, le32(0))
	case getVal64:
		p.write(value, le32(0x64))
	case getEFlags:
		p.write(value, le64(p.interfaceBits("lo0", request, 0x10000000)))
	case getUse:
		p.write(value, le32(1))
	case getIfType:
		p.write(value, le32(0x18, 1, 0))
	case getLinkState:
		p.write(value, []byte{6})
		p.write(value+2, le16(100))
	case getXFlags:
		p.write(value, le64(p.interfaceBits("lo0", request, 0x04000004)))
	case getFuncType:
		p.write(value, le64(1))
	case getZero8_a4:
		p.write(value, le64(0))
	case getZero16_9c:
		p.write(value, make([]byte, 16))
	case getZero132_90:
		p.write(value, make([]byte, 132))
	case getZero96_92:
		p.write(value, make([]byte, 96))
	case getNoSuchC3:
		return -eNXIO, true
	case getCap:
		p.write(value, le32(0x1203, 0x1203))
	case getBroadcast:
		return -eINVAL, true
	case getAddress, getMask:
		if six {
			return -eINVAL, true
		}
		if request == getAddress {
			p.write(value, []byte{16, domainInternet, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0})
		} else {
			p.write(value, []byte{5, domainInternet, 0, 0, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
		}
	case getTunnel, getTunnel6, getMedia, getMediaOld, getOpNotSupp44, getStatus:
		return -eOPNOTSUPP, true
	case getClat, getNat:
		return -eNOENT, true
	case getAddressFlags6, getLifetime6:
		if !six {
			return -eOPNOTSUPP, true
		}
		address, scope := [16]byte(p.read(value+8, 16)), p.u32(value+24)
		switch {
		case address == [16]byte{15: 1}, address == [16]byte{0: 0xfe, 1: 0x80, 15: 1} && scope == 1:
			if request == getLifetime6 {
				p.write(value, append(make([]byte, 16), le32(0xffffffff, 0xffffffff)...))
			} else {
				p.write(value, le32(0))
			}
		case address == [16]byte{0: 0xfe, 1: 0x80, 15: 1}:
			p.unimplemented("the flags or the lifetime of fe80::1 asked with a scope that is not the loopback's", []uint64{uint64(scope)})
			return -eNOSYS, true
		default:
			return -eADDRNOTAVAIL, true
		}
	case getNeighbours6:
		if !six {
			return -eOPNOTSUPP, true
		}
		drawn := sha256.Sum256([]byte("ipswrun: how long a neighbour of the loopback is taken to be there"))
		reachable := (512*(30000>>10) + le.Uint32(drawn[:])&(1024*(30000>>10))) / 1000
		p.write(value, append(le32(16384, 16384, 30000, reachable, 1000, 0x201, 3600), 64, 0, 0, 0))
	}
	return 0, true
}

// ifconfIoctl answers SIOCGIFCONF (0xc00c6924, #pragma pack(4) struct ifconf {int32 len; uint64 buf})
// for lo0, matching the 4 sockaddr entries measured on macOS 27.2.1 (AF_LINK, 127.0.0.1, ::1, fe80::1%lo0).
func (p *Process) ifconfIoctl(at uint64) int64 {
	ifcLen := int32(p.u32(at))
	ifcBuf := p.u64(at + 4)
	var name [16]byte
	copy(name[:], "lo0")
	entries := [][]byte{
		// AF_LINK (18), sdl_len=20, index=1, IFT_LOOP=0x18, nlen=3, "lo0" -> 36 bytes
		append(name[:], 20, 18, 1, 0, 0x18, 3, 0, 0, 'l', 'o', '0', 0, 0, 0, 0, 0, 0, 0, 0, 0),
		// AF_INET (2), 127.0.0.1 -> 32 bytes
		append(name[:], 16, domainInternet, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0),
		// AF_INET6 (30), ::1 -> 44 bytes
		append(name[:], 28, domainSix, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0),
		// AF_INET6 (30), fe80::1%lo0 (embedded scope 1) -> 44 bytes
		append(name[:], 28, domainSix, 0, 0, 0, 0, 0, 0, 0xfe, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0),
	}
	for _, i := range p.m.cardInterfaces {
		if i.attached {
			entries = append(entries, p.cardConf(i)...)
		}
	}
	total := 0
	for _, e := range entries {
		total += len(e)
	}
	if ifcLen < 0 {
		p.write(at, le32(uint32(total)))
		return 0
	}
	if ifcLen == 0 {
		p.write(at, le32(0))
		return 0
	}
	if ifcBuf == 0 {
		return -eFAULT
	}
	var out []byte
	for _, e := range entries {
		if len(out)+len(e) > int(ifcLen) {
			break
		}
		out = append(out, e...)
	}
	if len(out) > 0 {
		p.write(ifcBuf, out)
	}
	p.write(at, le32(uint32(len(out))))
	return 0
}

// addAddressIoctl is an address given to an interface (SIOCAIFADDR: its name, the address,
// where it sends to all, and the mask). As measured natively and as root in a virtual machine
// of macOS 27.2: an interface there is none of is ENXIO to anyone; of the loopback it is
// refused to a user (EPERM), and to root with no address in it (EINVAL), as it is to anyone on
// a socket of the newer domain; and root may give the loopback the address it has, with its
// mask or with none, of which the kernel then tells (see loopbackAddressAgain). Any other
// address, mask or interface would change the machine's network, and stops.
func (p *Process) addAddressIoctl(six bool, at uint64) (int64, bool) {
	r := p.read(at, 64)
	name, address, broad, mask := r[:16], r[16:32], r[32:48], r[48:64]
	if o := p.m.outside(); o != nil && len(o.name) < 16 && string(name[:len(o.name)+1]) == o.name+"\x00" {
		return 0, false
	}
	if string(name[:4]) != "lo0\x00" {
		return -eNXIO, true
	}
	none := make([]byte, 16)
	empty := bytes.Equal(address, none) && bytes.Equal(broad, none) && bytes.Equal(mask, none)
	switch {
	case six && empty:
		return -eINVAL, true
	case six:
		return 0, false
	case p.uid != 0:
		return -ePERM, true
	case empty:
		return -eINVAL, true
	}
	local := []byte{16, 2, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}
	masked := bytes.Equal(mask, []byte{16, 2, 0, 0, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	if !bytes.Equal(address, local) || !bytes.Equal(broad, none) || !masked && !bytes.Equal(mask, none) {
		return 0, false
	}
	p.loopbackAddressAgain(masked)
	return 0, true
}

// setDefault6 and getDefault6 are SIOCSDEFIFACE_IN6 and SIOCGDEFIFACE_IN6, of a struct in6_ndifreq:
// an interface's name and, in 8 bytes, the number of the interface that is the default.
const setDefault6, getDefault6 = 0xc0186955, 0xc0186956

// defaultInterface answers for the interface that addresses of the newer domain with no route
// are taken to be on (SIOCSDEFIFACE_IN6, SIOCGDEFIFACE_IN6), as measured on macOS 27.2.1 and, as
// root, in a virtual Mac: no interface of the name given is ENXIO, of a socket of either domain;
// a socket of the older domain is then told EOPNOTSUPP; the name is otherwise not looked at; a
// running Mac's is the loopback, which is what is read until it is set; a user may not set it
// (EPERM); and root sets the first 32 bits of the number, EINVAL for none and for one above every
// interface's. The number is only kept: no route is made of it.
func (p *Process) defaultInterface(six, set bool, at uint64) int64 {
	name := p.read(at, 16)
	o := p.m.outside()
	if !(o != nil && len(o.name) < 16 && string(name[:len(o.name)+1]) == o.name+"\x00") && string(name[:4]) != "lo0\x00" && p.m.cardNamed(name) == nil {
		return -eNXIO
	}
	if !six {
		return -eOPNOTSUPP
	}
	if !set {
		is := uint64(1)
		if p.m.default6 != 0 {
			is = uint64(p.m.default6)
		}
		p.write(at+16, le64(is))
		return 0
	}
	if p.uid != 0 {
		return -ePERM
	}
	to, most := p.u32(at+16), uint32(1)
	if o != nil && o.index > most {
		most = o.index
	}
	for _, i := range p.m.cardInterfaces {
		if i.attached && i.index > most {
			most = i.index
		}
	}
	switch {
	case to == 0 || to > most:
		return -eINVAL
	case to != 1 && (o == nil || to != o.index) && p.m.cardIndexed(to) == nil:
		p.unimplemented("the default interface of the newer domain set to a number between two interfaces'", []uint64{uint64(to)})
		return -eINVAL
	}
	p.m.default6 = to
	return 0
}

// interfaceOrder is SIOCSIFORDER (struct if_order: a count and where so many interface numbers
// are): root's (EPERM), no more than there are interfaces, each once, each an interface the
// machine has (ifnet_reset_order, EINVAL); none clears it. The kernel keeps the order, which a
// release kernel tells nobody of (SIOCGIFORDER is a development kernel's), as xnu's source has it.
// limit(divergence): the order of interfaces is kept and used for nothing: NECP's and the routes' choice of interface does not follow it
// limit(unmeasured): SIOCSIFORDER is from xnu's source and was not measured
func (p *Process) interfaceOrder(at uint64) int64 {
	if p.uid != 0 {
		return -ePERM
	}
	b := p.read(at, 16)
	count, list := le.Uint32(b), le.Uint64(b[8:])
	top := max(1, p.m.outsideIndex())
	for _, i := range p.m.cardInterfaces {
		top = max(top, i.index)
	}
	if count > top {
		return -eINVAL
	}
	if count == 0 {
		p.m.interfaceOrder = nil
		return 0
	}
	if list == 0 {
		return -eINVAL
	}
	if !p.readableAll(list, uint64(count)*4) {
		return -eFAULT
	}
	raw := p.read(list, uint64(count)*4)
	var order []uint32
	for k := range count {
		n := le.Uint32(raw[4*k:])
		if n == 0 || slices.Contains(order, n) || n != 1 && n != p.m.outsideIndex() && p.m.cardIndexed(n) == nil {
			return -eINVAL
		}
		order = append(order, n)
	}
	p.m.interfaceOrder = order
	return 0
}
