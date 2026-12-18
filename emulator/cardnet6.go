package emulator

import (
	"crypto/rand"
	"crypto/sha256"
	"time"
)

// The newer domain (IPv6) of the card's interface (cardnet.go), as the kernel keeps it beyond
// the driver: its link-local address, made when a program asks for it (SIOCLL_START, as
// IPConfiguration does: in6_ifattach_aliasreq and in6_ifattach_linklocal), with its interface
// identifier from the card's hardware address (in6_iid_from_hw, EUI-64); the groups the
// interface then listens to (in6_ifaupdate_aux: the address's solicited-node group, the
// link-local and interface-local all-nodes groups and the node information group of the
// machine's name), each with the link-level group it takes (33:33 and the group's last four
// bytes); the routes the kernel makes of it (the address by the loopback, its prefix
// fe80::/64 by the interface, and the multicast routes, of which only the first two are told
// to the routing sockets); and duplicate address detection (nd6_dad_start): the address is
// optimistic, a neighbour solicitation of it is sent with a nonce at once, and with no
// neighbour answering it is the interface's for good after the retransmission time (1 s, one
// solicitation, as net.inet6.ip6.dad_count and the interface's retrans say on the VM). What is
// told of each to the routing sockets and the event sockets, in what order and in what bytes,
// is as measured of a feth interface on macOS 27.2 (SIOCLL_START, SIOCLL_STOP and
// SIOCPROTODETACH_IN6 of it, with a routing socket and an event socket listening, and the
// frames its peer received).
//
// limit(divergence): a group joined is reported once (an MLDv2 state change of one record, as the first measured), not again as MLD's robustness has it, nor merged with others into one report; a group left is not reported
// limit(divergence): groups that were reported are left at once when an address goes, where the kernel leaves them once MLD's timer has run (measured: about half a second later)
// limit(divergence): the secured (CGA) link-local address IPConfiguration makes where net.inet6.send.opmode says SEND is on, as on the VM, is not made: the sysctl is not there, so it asks for the plain one

type cardAddr6 struct {
	addr           [16]byte // with no scope in it
	plen           int
	flags          uint32 // ia6_flags
	vltime, pltime uint32
	seq            int       // when it was given, among the interface's addresses
	ni             *[16]byte // the node-information group it joined, of the host name then
}

// cardGroup is a multicast group the interface listens to (struct ifmultiaddr): of the newer
// domain (16 bytes) or of the link (6), and how many hold it.
type cardGroup struct {
	addr   []byte
	refs   int
	handle uint64     // the address its driver knows it by (kext_ifnet.go), once given
	ifp    *kextIfnet // whose it is
}

const (
	in6IffOptimistic = 0x200 // IN6_IFF_OPTIMISTIC
	nd6Infinite      = 0xffffffff
	rtmNewMaddr      = 0xf  // RTM_NEWMADDR
	rtmDelMaddr      = 0x10 // RTM_DELMADDR
	rtmNewMaddr2     = 0x13 // RTM_NEWMADDR2
	kevInet6Subclass = 6    // KEV_INET6_SUBCLASS
	kevInet6NewUser  = 1    // KEV_INET6_NEW_USER_ADDR
	kevInet6Deleted  = 3    // KEV_INET6_ADDR_DELETED
	kevInet6NewLL    = 4    // KEV_INET6_NEW_LL_ADDR
	rtfLLInfo        = 0x400
	rtfLocal         = 0x200000
	dadRetrans       = time.Second // ND_IFINFO's retrans, by one solicitation (net.inet6.ip6.dad_count 1), as the VM's say
)

// isLinkLocal6 says whether the address is of the link's scope: fe80::/10, or a multicast group
// of the interface's or the link's scope, which the kernel keeps with the interface's number in
// its third and fourth bytes.
func isLinkLocal6(a []byte) bool {
	return a[0] == 0xfe && a[1]&0xc0 == 0x80 || a[0] == 0xff && (a[1]&0xf == 1 || a[1]&0xf == 2)
}

// sockaddrIn6 is a sockaddr_in6 of the address as the kernel keeps it: of the link's scope with
// the interface's number in it (KAME's embedded scope), the scope ID left 0.
func sockaddrIn6(a [16]byte, index uint32) []byte {
	b := make([]byte, 28)
	b[0], b[1] = 28, pfInet6
	copy(b[8:], a[:])
	if isLinkLocal6(a[:]) {
		b[10], b[11] = byte(index>>8), byte(index)
	}
	return b
}

// mask6 is the mask of so many bits as a sockaddr_in6, and as the kernel's tree keeps it (the
// family, the port and the flow all ones).
func mask6(bits int, tree bool) []byte {
	b := make([]byte, 28)
	b[0], b[1] = 28, pfInet6
	if tree {
		for k := 1; k < 8; k++ {
			b[k] = 0xff
		}
	}
	for k := 0; k < bits; k++ {
		b[8+k/8] |= 0x80 >> (k % 8)
	}
	return b
}

// linkGroup is a link-level group as a sockaddr_dl of no interface.
func linkGroup(mac []byte) []byte {
	b := make([]byte, 20)
	b[0], b[1], b[6] = 20, 18, 6
	copy(b[8:], mac)
	return b
}

// groupMAC is the link-level group of a group of the newer domain (ETHER_MAP_IPV6_MULTICAST).
func groupMAC(g []byte) []byte {
	return []byte{0x33, 0x33, g[12], g[13], g[14], g[15]}
}

// kernelHostname is the machine's name as the kernel has it, of which the node information
// group is made.
func (m *Machine) kernelHostname() string {
	if m.bootIdentity.HostnameSet {
		return m.bootIdentity.Hostname
	}
	return "emu.local"
}

// niGroup is the node information group of the name (in6_nigroup): ff02::2:ff and the first
// three bytes of the SHA-256 of its first label's length (a size_t) and the label, in lower
// case; false for no name or a label too long.
func niGroup(name string) ([16]byte, bool) {
	var g [16]byte
	label := name
	for k := range label {
		if label[k] == '.' {
			label = label[:k]
			break
		}
	}
	if name == "" || len(label) > 63 {
		return g, false
	}
	b := []byte(label)
	for k := range b {
		if 'A' <= b[k] && b[k] <= 'Z' {
			b[k] += 'a' - 'A'
		}
	}
	sum := sha256.Sum256(append(le64(uint64(len(b))), b...))
	g[0], g[1], g[11], g[12] = 0xff, 0x02, 2, 0xff
	copy(g[13:], sum[:3])
	return g, true
}

// linkLocal6 is the interface's link-local address, if it has one.
func (i *kextIfnet) linkLocal6() *cardAddr6 {
	for k := range i.in6 {
		if i.in6[k].addr[0] == 0xfe && i.in6[k].addr[1]&0xc0 == 0x80 {
			return &i.in6[k]
		}
	}
	return nil
}

// eui64 is the interface identifier of the card's hardware address (in6_iid_from_hw of an
// Ethernet): its first three bytes, ff:fe, its last three, the universal bit turned.
func eui64(mac []byte) ([8]byte, bool) {
	var id [8]byte
	if len(mac) != 6 || mac[0]&1 != 0 {
		return id, false
	}
	copy(id[:], []byte{mac[0] ^ 2, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]})
	return id, id != [8]byte{}
}

// llStart is SIOCLL_START of an in6_aliasreq that names no address, as IPConfiguration asks
// it: the newer domain attached if it is not, and the interface given its link-local address
// if it has none.
func (m *Machine) llStart(p *Process, i *kextIfnet, ifra []byte) int64 {
	if ifra[17] == pfInet6 {
		p.unimplemented("a link-local address given by its asker (SIOCLL_START of an address)", nil)
		return -eNOSYS
	}
	if i.flags&iffMulticast == 0 {
		return -eINVAL
	}
	if !i.protocols[pfInet6] {
		m.attachProtocol(p, i, pfInet6)
	}
	if i.linkLocal6() != nil {
		return 0
	}
	id, ok := eui64(i.lladdr)
	if !ok {
		p.unimplemented("a link-local address of an interface whose hardware address gives no identifier", nil)
		return -eNOSYS
	}
	var a [16]byte
	a[0], a[1] = 0xfe, 0x80
	copy(a[8:], id[:])
	m.addAddress6(p, i, cardAddr6{addr: a, plen: 64, flags: in6IffOptimistic, vltime: nd6Infinite, pltime: nd6Infinite})
	return 0
}

// addAddress6 is in6_update_ifa and in6_ifattach_linklocal of a link-local address: the
// address, its route by the loopback, the groups it joins, its prefix's route, the event, and
// its duplicate address detection begun.
func (m *Machine) addAddress6(p *Process, i *kextIfnet, a cardAddr6) {
	i.addrSeq++
	a.seq = i.addrSeq
	i.in6 = append(i.in6, a)
	p.routeMessage(pfInet6, p.address6Message(i, a, rtmNewAddr))
	m.addRoute6(p, &route6{dst: a.addr, plen: 128, flags: rtfUp | rtfHost | rtfLLInfo | rtfLocal | rtfIfScope, ifp: i, ifa: a.addr, local: true}, true)
	sol := [16]byte{0xff, 0x02, 11: 1, 12: 0xff}
	copy(sol[13:], a.addr[13:])
	m.joinGroup6(p, i, sol, true)
	m.joinGroup6(p, i, [16]byte{0xff, 0x02, 15: 1}, false)
	if ni, ok := niGroup(m.kernelHostname()); ok {
		m.joinGroup6(p, i, ni, true)
		i.in6[len(i.in6)-1].ni = &ni
	}
	m.joinGroup6(p, i, [16]byte{0xff, 0x01, 15: 1}, false)
	for _, r := range []struct {
		dst  [16]byte
		plen int
	}{{[16]byte{0xff, 0x02}, 32}, {[16]byte{0xff, 0x01}, 32}, {[16]byte{0xff}, 8}} {
		m.addRoute6(p, &route6{dst: r.dst, plen: r.plen, flags: rtfUp | rtfCloning | rtfIfScope, ifp: i, ifa: a.addr, multicast: true}, false)
	}
	var prefix [16]byte
	copy(prefix[:8], a.addr[:8])
	m.addRoute6(p, &route6{dst: prefix, plen: a.plen, flags: rtfUp | rtfCloning | rtfDone | rtfIfScope, ifp: i, ifa: a.addr}, true)
	p.kernelEvent(kevNetworkClass, kevInet6Subclass, kevInet6NewLL, inet6EventData(i, a))
	m.startDAD(i, a.addr, a.seq)
}

// startDAD is nd6_dad_start of an optimistic address: a neighbour solicitation of it from the
// unspecified address to its solicited-node group, with a nonce (RFC 7527) as measured, and
// once the retransmission time has passed with no answer, the address is no longer optimistic
// and the event sockets are told (KEV_INET6_NEW_USER_ADDR).
func (m *Machine) startDAD(i *kextIfnet, addr [16]byte, seq int) {
	sol := [16]byte{0xff, 0x02, 11: 1, 12: 0xff}
	copy(sol[13:], addr[13:])
	nonce := make([]byte, 6)
	if _, err := rand.Read(nonce); err != nil {
		stopf("a nonce for duplicate address detection: %v", err)
	}
	ns := append([]byte{135, 0, 0, 0, 0, 0, 0, 0}, addr[:]...)
	ns = append(append(ns, 14, 1), nonce...)
	m.sendICMP6(i, [16]byte{}, sol, 255, nil, ns)
	m.afterNet(dadRetrans, func() {
		a := i.address6(addr)
		if a == nil || a.seq != seq || a.flags&in6IffOptimistic == 0 { // gone, or given again since
			return
		}
		a.flags &^= in6IffOptimistic
		if p := m.kext.anyProcess(); p != nil {
			p.kernelEvent(kevNetworkClass, kevInet6Subclass, kevInet6NewUser, inet6EventData(i, *a))
		}
	})
}

// address6 is the interface's address that is that one.
func (i *kextIfnet) address6(addr [16]byte) *cardAddr6 {
	for k := range i.in6 {
		if i.in6[k].addr == addr {
			return &i.in6[k]
		}
	}
	return nil
}

// llStop is SIOCLL_STOP (in6ctl_llstop): the interface's link-local addresses taken away, and
// their prefix.
func (m *Machine) llStop(p *Process, i *kextIfnet) {
	for a := i.linkLocal6(); a != nil; a = i.linkLocal6() {
		m.purgeAddress6(p, i, *a)
	}
}

// purgeAddress6 is in6_purgeaddr of an address, as measured: its route by the loopback goes,
// the address is told gone (RTM_DELADDR, then KEV_INET6_ADDR_DELETED), the groups it held are
// left, and its prefix's route goes with the last address on it.
func (m *Machine) purgeAddress6(p *Process, i *kextIfnet, a cardAddr6) {
	if r := m.findRoute6(a.addr, 128, i); r != nil {
		m.deleteRoute6(p, r, true)
	}
	for k := range i.in6 {
		if i.in6[k].addr == a.addr {
			i.in6 = append(i.in6[:k:k], i.in6[k+1:]...)
			break
		}
	}
	p.routeMessage(pfInet6, p.address6Message(i, a, rtmDelAddr))
	a.flags = 0
	p.kernelEvent(kevNetworkClass, kevInet6Subclass, kevInet6Deleted, inet6EventData(i, a))
	// The groups never reported go at once; those reported, after.
	sol := [16]byte{0xff, 0x02, 11: 1, 12: 0xff}
	copy(sol[13:], a.addr[13:])
	m.leaveGroup6(p, i, [16]byte{0xff, 0x01, 15: 1})
	m.leaveGroup6(p, i, [16]byte{0xff, 0x02, 15: 1})
	var prefix [16]byte
	copy(prefix[:8], a.addr[:8])
	if r := m.findRoute6(prefix, a.plen, i); r != nil && !r.multicast {
		m.deleteRoute6(p, r, true)
	}
	m.leaveGroup6(p, i, sol)
	if a.ni != nil {
		m.leaveGroup6(p, i, *a.ni)
	}
	if len(i.in6) == 0 {
		for _, r := range slicesClone(m.routes6) {
			if r.ifp == i && r.multicast {
				m.deleteRoute6(p, r, false)
			}
		}
	}
}

// purge6 is in6_purgeif: every address of the newer domain taken away.
func (m *Machine) purge6(p *Process, i *kextIfnet) {
	for len(i.in6) > 0 {
		m.purgeAddress6(p, i, i.in6[0])
	}
}

// joinGroup6 is in6_joingroup of a group on the interface: one more holds it if it is held;
// otherwise it is the interface's (if_addmulti: its link-level group first, if that is not
// held), told to the routing sockets (RTM_NEWMADDR), the driver told of a new link-level group
// (SIOCADDMULTI), and reported on the link if MLD reports it (not the all-nodes groups, nor one
// of the interface's own scope).
func (m *Machine) joinGroup6(p *Process, i *kextIfnet, g [16]byte, report bool) {
	if c := i.group(g[:]); c != nil {
		c.refs++
		return
	}
	mac := groupMAC(g[:])
	newLink := false
	if c := i.group(mac); c != nil {
		c.refs++
	} else {
		i.groups = append([]*cardGroup{{addr: mac, refs: 1}}, i.groups...)
		newLink = true
	}
	i.groups = append([]*cardGroup{{addr: g[:], refs: 1}}, i.groups...)
	p.routeMessage(pfInet6, p.groupMessage(i, g[:], rtmNewMaddr))
	if newLink {
		p.driverIoctlNothing(i, 0x80206931) // SIOCADDMULTI
	}
	if report {
		m.reportGroup6(i, g, 4) // CHANGE_TO_EXCLUDE_MODE
	}
}

// leaveGroup6 is in6_leavegroup: one fewer holds it, and with none it is not the interface's,
// told (RTM_DELMADDR), nor its link-level group with none left holding that, the driver told
// (SIOCDELMULTI).
func (m *Machine) leaveGroup6(p *Process, i *kextIfnet, g [16]byte) {
	c := i.group(g[:])
	if c == nil {
		return
	}
	if c.refs--; c.refs > 0 {
		return
	}
	i.dropGroup(c)
	p.routeMessage(pfInet6, p.groupMessage(i, g[:], rtmDelMaddr))
	if l := i.group(groupMAC(g[:])); l != nil {
		if l.refs--; l.refs == 0 {
			i.dropGroup(l)
			p.driverIoctlNothing(i, 0x80206932) // SIOCDELMULTI
		}
	}
}

func (i *kextIfnet) group(addr []byte) *cardGroup {
	for _, c := range i.groups {
		if string(c.addr) == string(addr) {
			return c
		}
	}
	return nil
}

func (i *kextIfnet) dropGroup(c *cardGroup) {
	for k := range i.groups {
		if i.groups[k] == c {
			i.groups = append(i.groups[:k:k], i.groups[k+1:]...)
			return
		}
	}
}

// reportGroup6 is MLDv2's report of a change of one group (mld_v2_enqueue_group_record): from
// the interface's link-local address, hop limit 1, with a hop-by-hop header that alerts routers,
// to ff02::16.
func (m *Machine) reportGroup6(i *kextIfnet, g [16]byte, kind byte) {
	var src [16]byte
	if ll := i.linkLocal6(); ll != nil {
		src = ll.addr
	}
	report := append([]byte{143, 0, 0, 0, 0, 0, 0, 1, kind, 0, 0, 0}, g[:]...)
	m.sendICMP6(i, src, [16]byte{0xff, 0x02, 15: 0x16}, 1, []byte{58, 0, 1, 0, 5, 2, 0, 0}, report)
}

// sendICMP6 sends an ICMPv6 message from the interface to a group of the link: its Ethernet
// header to the group's link-level address, its IPv6 header (no class, no flow), any hop-by-hop
// header, the message with its checksum.
func (m *Machine) sendICMP6(i *kextIfnet, src, dst [16]byte, hlim byte, hbh, msg []byte) {
	sum := internetSum(append(append(append(append([]byte(nil), src[:]...), dst[:]...), be32(uint32(len(msg)))...), append([]byte{0, 0, 0, 58}, msg...)...))
	msg[2], msg[3] = byte(sum>>8), byte(sum)
	next := byte(58)
	if hbh != nil {
		next = 0
	}
	payload := append(hbh, msg...)
	ip := []byte{0x60, 0, 0, 0, byte(len(payload) >> 8), byte(len(payload)), next, hlim}
	ip = append(append(append(ip, src[:]...), dst[:]...), payload...)
	frame := append(append(groupMAC(dst[:]), i.lladdr...), 0x86, 0xdd)
	m.cardSend(i, append(frame, ip...))
}

func be32(v uint32) []byte { return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }

// internetSum is the Internet checksum of b (RFC 1071).
func internetSum(b []byte) uint16 {
	var s uint32
	for k := 0; k+1 < len(b); k += 2 {
		s += uint32(b[k])<<8 | uint32(b[k+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// address6Message is an ifa_msghdr of an address of the newer domain: told (RTM_NEWADDR,
// RTM_DELADDR) with its mask, the interface as a link and the address, of RTF_CLONING, as
// measured of feth; in NET_RT_IFLIST without the interface.
func (p *Process) address6Message(i *kextIfnet, a cardAddr6, kind byte) []byte {
	m := append(le16(0), 5, kind)
	addrs := uint32(rtaNetmask | rtaIfa)
	if kind != 0 {
		addrs |= rtaIfp
	} else {
		kind = rtmNewAddr
		m[3] = kind
	}
	m = append(m, le32(addrs, rtfCloning)...)
	m = append(m, le16(uint16(i.index), 0)...)
	m = append(m, le32(i.metric)...)
	m = append(m, mask6(a.plen, false)...)
	if addrs&rtaIfp != 0 {
		m = append(m, (*Process)(nil).linkAddress(i)...)
	}
	m = append(m, sockaddrIn6(a.addr, i.index)...)
	le.PutUint16(m, uint16(len(m)))
	return m
}

// groupMessage is an ifma_msghdr of a group of the newer domain (RTM_NEWMADDR, RTM_DELMADDR):
// its link-level group, the interface as a link, and the group.
func (p *Process) groupMessage(i *kextIfnet, g []byte, kind byte) []byte {
	m := append(le16(0), 5, kind)
	m = append(m, le32(rtaGateway|rtaIfp|rtaIfa, 0)...)
	m = append(m, le16(uint16(i.index), 0)...)
	m = append(m, linkGroup(groupMAC(g))...)
	m = append(m, (*Process)(nil).linkAddress(i)...)
	m = append(m, sockaddrIn6([16]byte(g), i.index)...)
	le.PutUint16(m, uint16(len(m)))
	return m
}

// cardGroupList is the interface's groups in NET_RT_IFLIST2 (RTM_NEWMADDR2, with how many hold
// each), the last joined first, as the kernel keeps them: one of the newer domain with its
// link-level group, the interface and the group; one of the link with the interface and itself.
func (p *Process) cardGroupList(i *kextIfnet, family int32) []byte {
	var out []byte
	for _, c := range i.groups {
		of := int32(18) // AF_LINK
		if len(c.addr) == 16 {
			of = pfInet6
		}
		if family != 0 && family != of {
			continue // of another family (sysctl_iflist2)
		}
		m := append(le16(0), 5, rtmNewMaddr2)
		addrs := uint32(rtaIfp | rtaIfa)
		if len(c.addr) == 16 {
			addrs |= rtaGateway
		}
		m = append(m, le32(addrs, 0)...)
		m = append(m, le16(uint16(i.index), 0)...)
		m = append(m, le32(uint32(c.refs))...)
		if len(c.addr) == 16 {
			m = append(m, linkGroup(groupMAC(c.addr))...)
			m = append(m, p.linkAddress(i)...)
			m = append(m, sockaddrIn6([16]byte(c.addr), i.index)...)
		} else {
			m = append(m, p.linkAddress(i)...)
			m = append(m, linkGroup(c.addr)...)
		}
		le.PutUint16(m, uint16(len(m)))
		out = append(out, m...)
	}
	return out
}

// inet6EventData is struct kev_in6_data of an address: the interface, the address, no net nor
// other end, its mask, its prefix's length, its flags, its lifetimes (none expiring), and no
// hardware address, as measured.
func inet6EventData(i *kextIfnet, a cardAddr6) []byte {
	d := append(i.netEventData(), sockaddrIn6(a.addr, i.index)...)
	d = append(d, make([]byte, 56)...)
	d = append(d, mask6(a.plen, false)...)
	d = append(d, le32(uint32(a.plen), a.flags)...)
	d = append(d, make([]byte, 8)...)
	d = append(d, le32(a.vltime, a.pltime)...)
	return append(d, make([]byte, 8)...)
}

// address6Asked is the interface's address an in6_ifreq names (its sockaddr_in6 after the name),
// its scope by its ID or within it.
func (i *kextIfnet) address6Asked(sa []byte) *cardAddr6 {
	if sa[1] != pfInet6 {
		return nil
	}
	a := [16]byte(sa[8:24])
	if isLinkLocal6(a[:]) {
		scope := uint32(a[2])<<8 | uint32(a[3])
		if id := le.Uint32(sa[24:]); id != 0 {
			scope = id
		}
		if scope != 0 && scope != i.index {
			return nil
		}
		a[2], a[3] = 0, 0
	}
	return i.address6(a)
}

// cardList6 is the interface's addresses of the newer domain in NET_RT_IFLIST.
func (p *Process) cardList6(i *kextIfnet, a cardAddr6) []byte {
	return p.address6Message(i, a, 0)
}

// netTimer is something the machine's network layer does at a time (a timeout of its own).
type netTimer struct {
	due time.Time
	do  func()
}

// afterNet has the network layer do something once so long has passed on the machine's clock.
func (m *Machine) afterNet(d time.Duration, do func()) {
	m.netTimers = append(m.netTimers, netTimer{m.clock.now().Add(d), do})
}

// runNetTimers does what is due, and says when the next is.
func (m *Machine) runNetTimers(now time.Time) (next time.Time) {
	for k := 0; k < len(m.netTimers); {
		t := m.netTimers[k]
		if t.due.After(now) {
			next = earlier(next, t.due)
			k++
			continue
		}
		m.netTimers = append(m.netTimers[:k:k], m.netTimers[k+1:]...)
		t.do()
	}
	return next
}

func slicesClone[T any](s []T) []T { return append([]T(nil), s...) }

// route6 is a route of the newer domain the kernel made of an address of the card's interface.
type route6 struct {
	dst       [16]byte
	plen      int
	flags     uint32
	ifp       *kextIfnet
	ifa       [16]byte
	local     bool // the address's own, by the loopback, its gateway the interface's hardware address
	multicast bool // one of the multicast routes, made with no word to the routing sockets
}

func (m *Machine) findRoute6(dst [16]byte, plen int, i *kextIfnet) *route6 {
	for _, r := range m.routes6 {
		if r.dst == dst && r.plen == plen && r.ifp == i {
			return r
		}
	}
	return nil
}

// addRoute6 makes the route, told to the routing sockets (RTM_ADD) if tell says.
func (m *Machine) addRoute6(p *Process, r *route6, tell bool) {
	m.routes6 = append(m.routes6, r)
	if tell {
		p.routeMessage(pfInet6, p.route6Message(r, 1))
	}
}

// deleteRoute6 takes the route away, condemned and down (and no longer a neighbour's), told
// (RTM_DELETE) if tell says.
func (m *Machine) deleteRoute6(p *Process, r *route6, tell bool) {
	for k := range m.routes6 {
		if m.routes6[k] == r {
			m.routes6 = append(m.routes6[:k:k], m.routes6[k+1:]...)
			break
		}
	}
	r.flags = r.flags&^(rtfUp|rtfLLInfo) | rtfCondemned
	if tell {
		p.routeMessage(pfInet6, p.route6Message(r, 2))
	}
}

// route6Message is a route as rt_msg1 tells it, as measured: an address's own by where to and
// its interface's hardware address, of the interface; a prefix's by where to, the interface as a
// link, its mask as the tree keeps it, the interface and the address, of no interface number.
func (p *Process) route6Message(r *route6, kind byte) []byte {
	i := r.ifp
	if r.local {
		h := routeMessageHead(92, kind, r.flags, rtaDst|rtaGateway)
		le.PutUint16(h[4:], uint16(i.index))
		gw := cardLink(i)
		gw[6] = 6
		copy(gw[8:], i.lladdr)
		return routeMsg1(h, sockaddrIn6(r.dst, i.index), gw)
	}
	h := routeMessageHead(92, kind, r.flags, rtaDst|rtaGateway|rtaNetmask|rtaIfp|rtaIfa)
	return routeMsg1(h, sockaddrIn6(r.dst, i.index), cardLink(i), mask6(r.plen, true), (*Process)(nil).linkAddress(i), sockaddrIn6(r.ifa, i.index))
}

// cardForScope is the card's interface a link-scoped destination is sent by: by the interface an
// IPV6_PKTINFO names, or the destination's scope ID.
func (m *Machine) cardForScope(dst []byte, pktIf uint32) *kextIfnet {
	index := pktIf
	if index == 0 {
		index = le.Uint32(dst[24:])
	}
	if index <= 1 {
		return nil
	}
	return m.cardIndexed(index)
}

// cardRawSend6 is rip6_output of a raw socket's packet to a group of the link by the card's
// interface: from the address IPV6_PKTINFO gives, or the interface's link-local one (none while
// it has none), with the hop limit IPV6_HOPLIMIT gives or the socket's multicast one (1 unless
// set) (in6_selecthlim) and its traffic class, its checksum where the kernel puts one (ICMPv6's
// always; an offset below -1 is EINVAL), to the group's link-level address. One larger than the
// interface's MTU, which the kernel would fragment, stops.
// limit(divergence): a packet to a group the machine itself listens to is not looped back to it, nor one to a neighbour's unicast address sent (no neighbour is resolved): the latter stops
func (p *Process) cardRawSend6(ic *icmp, i *kextIfnet, pktSrc []byte, dst [16]byte, class, hopLimit uint32, hasHops bool, data []byte) int64 {
	if ic.proto != protoICMPv6 && ic.cksum < -1 {
		return -eINVAL
	}
	if dst[0] != 0xff {
		p.unimplemented("a raw packet to a neighbour on the card's link, whose hardware address would be found by neighbour discovery", nil)
		return -eNOSYS
	}
	if dst[1]&0xf == 1 {
		return int64(len(data)) // of the interface's own scope: it does not leave the interface
	}
	var src [16]byte
	if pktSrc != nil {
		src = [16]byte(pktSrc)
	}
	if src == [16]byte{} {
		if ll := i.linkLocal6(); ll != nil {
			src = ll.addr
		}
	}
	hops := byte(1)
	if v, ok := ic.kept[[2]uint64{levelSix, 10}]; ok && v != 0xFFFFFFFF {
		hops = byte(v)
	}
	if hasHops {
		hops = byte(hopLimit)
	}
	if 40+len(data) > int(i.mtu) {
		p.unimplemented("a raw packet larger than the card's MTU, which the kernel would fragment", nil)
		return -eNOSYS
	}
	msg := append([]byte(nil), data...)
	at := -1
	if ic.proto == protoICMPv6 {
		at = 2
	} else if ic.cksum >= 0 {
		at = int(ic.cksum)
	}
	if at >= 0 {
		if at+2 > len(msg) {
			return -eINVAL
		}
		msg[at], msg[at+1] = 0, 0
		sum := internetSum(append(append(append(append([]byte(nil), src[:]...), dst[:]...), be32(uint32(len(msg)))...), append([]byte{0, 0, 0, ic.proto}, msg...)...))
		msg[at], msg[at+1] = byte(sum>>8), byte(sum)
	}
	ip := []byte{0x60 | byte(class>>4), byte(class << 4), 0, 0, byte(len(msg) >> 8), byte(len(msg)), ic.proto, hops}
	ip = append(append(append(ip, src[:]...), dst[:]...), msg...)
	frame := append(append(groupMAC(dst[:]), i.lladdr...), 0x86, 0xdd)
	p.m.cardSend(i, append(frame, ip...))
	return int64(len(data))
}
