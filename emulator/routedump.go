package emulator

import (
	"bytes"
	"cmp"
	"slices"
)

// The machine's routing table as the kernel dumps it to a program that asks by sysctl
// {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP or NET_RT_DUMP2, 0}: what netstat -r reads. Each
// route is a message of RTM_GET (struct rt_msghdr) or RTM_GET2 (struct rt_msghdr2) with where
// to, by what, its mask as the tree keeps it (none for a host's) and the interface's address,
// each rounded to four bytes (rt_msg2), in the order the kernel's trees are walked: the older
// domain's then the newer's, each by its key (the address as the kernel keeps it, then the
// interface a scoped route is of), the more specific of the same key first (sysctl_dumpentry).
//
// The routes are the loopback's, which every Mac has, configd's by the loopback for what is sent
// to many on the local net where it has added it (routesocket.go), and on a machine with the card those the
// kernel made of the card's addresses (cardnet6.go) and those of the older domain made of its
// subnet or asked for by root (cardroute.go). The bytes of each are those the VM's dump has
// (macOS 27.2, its en0 and lo0, as a user and as root), but for what counts: how many hold a
// route and how often it was used are said as none. NET_RT_FLAGS is the dump of the routes with
// any of the flags it gives (sysctl_dumpentry), as xnu's source has it.
//
// As measured: a family no route has is nothing, in no bytes; with no room for all of it the
// messages that fit are written and it is ENOMEM; other than six numbers is EINVAL; to write
// is EPERM as a user (as root it was not measured, and stops).
//
// limit(divergence): a route's reference count and use (rtm_refcnt, rtm_use) are said as none; the kernel counts the sockets and packets that went by it
// limit(divergence): no neighbour's route (an ARP or NDP entry: the router's, the subnet's broadcast address's, a group's) is there: the machine's own IP layer sends nothing by the card, its sockets going out by the host's, so the kernel would have resolved none
// limit(unmeasured): the routes a user's program is not shown (the VM's kernel shows an ad-hoc signed program as a user no route cloned of another, where netstat as a user is shown them) are not told apart, none being cloned here
// limit(unmeasured): the loopback's routes are those of a Mac (macOS 27.2); an iPhone's were not measured
// limit(unmeasured): NET_RT_FLAGS (arp -a's dump) is from xnu's source and was not measured
// limit(unmeasured): configd's 224.0.0.0/24 by the loopback is dumped as the kernel told of it taken away (macOS 27.2), with RTF_UP and not RTF_CONDEMNED or RTF_DONE; its dump was not measured

const (
	netRouteDump  = 1 // NET_RT_DUMP
	netRouteFlags = 2 // NET_RT_FLAGS: those of any of the flags the sixth number gives
	netRouteDump2 = 7 // NET_RT_DUMP2

	iftLoopback = 0x18 // IFT_LOOP
)

// dumpedRoute is a route as sysctl_dumpentry tells it.
type dumpedRoute struct {
	family byte
	key    []byte // its address as the tree keeps it (embedded scope and all)
	scope  uint32 // the interface of a scoped route, 0 for one of none
	bits   int    // its mask's length, that of the whole address for a host's
	index  uint32
	flags  uint32
	mtu    uint32
	expire int32
	pipes  uint32 // its receive and send pipes (the loopback's routes of the older domain have them)
	addrs  [][]byte
	which  uint32
}

// answersRouteDump says whether the machine's routes are known to be all there are: those of a
// machine with no network, or with the card. A machine whose way out is the host's interface
// has the host's routes, which are not modelled.
func (m *Machine) answersRouteDump() bool {
	return !m.cfg.Network || m.hasCard()
}

// sysctlRoutes answers the dump of the routing table.
func (p *Process) sysctlRoutes(mib []int32, oldp, oldlenp, newp uint64, a []uint64) int64 {
	switch {
	case len(mib) != 6:
		return -eINVAL
	case newp != 0 && p.uid != 0:
		return -ePERM
	case newp != 0:
		p.unimplemented("sysctl of the routing table written to as root", a)
		return -eNOSYS
	}
	family, kind := mib[3], byte(4) // RTM_GET
	if mib[4] == netRouteDump2 {
		kind = 0x14 // RTM_GET2
	}
	var msgs [][]byte
	total := 0
	for _, r := range p.routeTable() {
		if family != 0 && int32(r.family) != family || mib[4] == netRouteFlags && r.flags&uint32(mib[5]) == 0 {
			continue
		}
		msgs = append(msgs, r.message(kind))
		total += len(msgs[len(msgs)-1])
	}
	switch {
	case oldlenp == 0 && oldp != 0 && total > 0:
		return -eNOMEM // no room, the length not given (sysctl_create_user_req)
	case oldlenp == 0:
		return 0
	case oldp == 0:
		p.write(oldlenp, le64(uint64(total)))
		return 0
	}
	room := le.Uint64(p.read(oldlenp, 8))
	var out []byte
	for _, msg := range msgs {
		if uint64(len(out)+len(msg)) > room {
			p.write(oldp, out)
			p.write(oldlenp, le64(uint64(len(out))))
			return -eNOMEM
		}
		out = append(out, msg...)
	}
	p.write(oldp, out)
	p.write(oldlenp, le64(uint64(len(out))))
	return 0
}

// message is the route as rt_msg2 makes it for the dump: the header of the kind, the route's
// flags, interface and metrics, then its addresses each rounded to four bytes.
func (r dumpedRoute) message(kind byte) []byte {
	m := routeMessageHead(92, kind, r.flags, r.which)
	le.PutUint16(m[4:], uint16(r.index))
	le.PutUint32(m[40:], r.mtu)
	le.PutUint32(m[48:], uint32(r.expire))
	le.PutUint32(m[52:], r.pipes)
	le.PutUint32(m[56:], r.pipes)
	for _, a := range r.addrs {
		m = append(m, a...)
		for len(m)%4 != 0 {
			m = append(m, 0)
		}
	}
	le.PutUint16(m, uint16(len(m)))
	return m
}

// routeTable is the machine's routes in the order the kernel walks them.
func (p *Process) routeTable() []dumpedRoute {
	lo4 := inetAddress(127, 0, 0, 1)
	routes := []dumpedRoute{
		{family: domainInternet, key: []byte{127, 0, 0, 0}, bits: 8, index: 1, flags: rtfUp | rtfCloning | rtfStatic, mtu: loopbackMTU, pipes: 0xc000,
			addrs: [][]byte{inetAddress(127, 0, 0, 0), lo4, rnMask([4]byte{255}), lo4}, which: rtaDst | rtaGateway | rtaNetmask | rtaIfa},
		{family: domainInternet, key: []byte{127, 0, 0, 1}, bits: 32, index: 1, flags: rtfUp | rtfHost | rtfLocal, mtu: loopbackMTU, pipes: 0xc000,
			addrs: [][]byte{lo4, lo4, lo4}, which: rtaDst | rtaGateway | rtaIfa},
	}
	if p.m.multicastRoute {
		// configd's route for what is sent to many on the local net by the loopback, as the
		// kernel told of it taken away (routesocket.go).
		routes = append(routes, dumpedRoute{family: domainInternet, key: []byte{224, 0, 0, 0}, bits: 24, index: 1, flags: rtfUp | rtfCloning | rtfStatic | rtfMulticast, mtu: loopbackMTU, pipes: 0xc000,
			addrs: [][]byte{inetAddress(224, 0, 0, 0), loopbackLink, rnMask([4]byte{255, 255, 255}), lo4}, which: rtaDst | rtaGateway | rtaNetmask | rtaIfa})
	}
	for _, r := range p.m.routes4 {
		d := dumpedRoute{family: domainInternet, key: r.dst[:], bits: 32, flags: r.flags &^ rtfDone, expire: r.expire, which: rtaDst | rtaGateway | rtaIfa}
		if r.ifp != nil {
			d.index, d.mtu = r.ifp.index, r.ifp.mtu
			if r.flags&rtfIfScope != 0 {
				d.scope = r.ifp.index
			}
		}
		d.addrs = [][]byte{sockaddrIn(r.dst), p.scrubbedGateway(r.gateway)}
		if r.flags&rtfHost == 0 {
			d.which |= rtaNetmask
			d.bits = maskBits(r.mask[:])
			mask := rnMask(r.mask)
			if r.mask == ([4]byte{}) {
				mask = make([]byte, 4) // the mask of none trimmed to nothing (rtm_scrub), as measured of the default route
			}
			d.addrs = append(d.addrs, mask)
		}
		d.addrs = append(d.addrs, sockaddrIn(r.ifa))
		routes = append(routes, d)
	}

	var lo6, ll6 [16]byte
	lo6[15] = 1
	ll6[0], ll6[1], ll6[15] = 0xfe, 0x80, 1
	loLink := append([]byte{20, 18, 1, 0, iftLoopback}, make([]byte, 15)...) // link#1, with no address
	loop6 := func(dst [16]byte, bits int, flags uint32, gw, ifa []byte) dumpedRoute {
		d := dumpedRoute{family: pfInet6, key: sockaddrIn6(dst, 1)[8:24], bits: bits, index: 1, flags: flags, mtu: loopbackMTU, which: rtaDst | rtaGateway | rtaIfa}
		if flags&rtfIfScope != 0 {
			d.scope = 1
		}
		d.addrs = [][]byte{sockaddrIn6(dst, 1), gw}
		if bits < 128 {
			d.which |= rtaNetmask
			d.addrs = append(d.addrs, treeMask6(bits))
		}
		d.addrs = append(d.addrs, ifa)
		return d
	}
	group := uint32(rtfUp | rtfCloning | rtfMulticast | rtfIfScope)
	routes = append(routes,
		loop6(lo6, 128, rtfUp|rtfHost|rtfLLInfo|rtfLocal, sockaddrIn6(lo6, 1), sockaddrIn6(lo6, 1)),
		loop6([16]byte{0xfe, 0x80}, 64, rtfUp|rtfPRCloning|rtfIfScope, sockaddrIn6(ll6, 1), sockaddrIn6(ll6, 1)),
		loop6(ll6, 128, rtfUp|rtfHost|rtfLLInfo|rtfLocal|rtfIfScope, loLink, sockaddrIn6(ll6, 1)),
		loop6([16]byte{0xff}, 8, group, sockaddrIn6(lo6, 1), sockaddrIn6(lo6, 1)),
		loop6([16]byte{0xff, 0x01}, 32, group, sockaddrIn6(lo6, 1), sockaddrIn6(lo6, 1)),
		loop6([16]byte{0xff, 0x02}, 32, group, sockaddrIn6(lo6, 1), sockaddrIn6(lo6, 1)))
	for _, r := range p.m.routes6 {
		i := r.ifp
		d := dumpedRoute{family: pfInet6, key: sockaddrIn6(r.dst, i.index)[8:24], bits: r.plen, index: i.index, flags: r.flags &^ rtfDone, mtu: i.mtu, which: rtaDst | rtaGateway | rtaIfa}
		if r.flags&rtfIfScope != 0 {
			d.scope = i.index
		}
		if r.multicast {
			d.flags |= rtfMulticast
		}
		if r.local {
			// The address's own route is by the loopback, its gateway the interface's hardware
			// address.
			d.index, d.mtu = 1, loopbackMTU
			gw := cardLink(i)
			gw[6] = byte(len(i.lladdr))
			copy(gw[8:], p.shownHardwareAddress(i))
			d.addrs = [][]byte{sockaddrIn6(r.dst, i.index), gw, sockaddrIn6(r.ifa, i.index)}
		} else {
			d.which |= rtaNetmask
			d.addrs = [][]byte{sockaddrIn6(r.dst, i.index), cardLink(i), treeMask6(r.plen), sockaddrIn6(r.ifa, i.index)}
		}
		routes = append(routes, d)
	}
	slices.SortStableFunc(routes, func(a, b dumpedRoute) int {
		return cmp.Or(cmp.Compare(a.family, b.family), bytes.Compare(a.key, b.key), cmp.Compare(a.scope, b.scope), cmp.Compare(b.bits, a.bits))
	})
	return routes
}

// scrubbedGateway is a route's gateway as the dump gives it to the process: a link's hardware
// address hidden from those not shown it (rtm_scrub).
func (p *Process) scrubbedGateway(gw []byte) []byte {
	if len(gw) < 8 || gw[1] != 18 || gw[6] != 6 || 8+int(gw[5])+int(gw[6]) > len(gw) {
		return gw
	}
	if p.uid == 0 || p.platform {
		return gw
	}
	gw = slices.Clone(gw)
	at := 8 + int(gw[5])
	copy(gw[at:at+6], []byte{2, 0, 0, 0, 0, 0})
	return gw
}

// shownHardwareAddress is the interface's hardware address as the process is shown it.
func (p *Process) shownHardwareAddress(i *kextIfnet) []byte {
	sdl := p.linkAddress(i)
	at := 8 + int(sdl[5])
	return sdl[at : at+int(sdl[6])]
}

// treeMask6 is a mask of the newer domain as the kernel's tree keeps it and the dump gives it:
// the family, port and flow all ones, and its length up to its last byte that is not zero.
func treeMask6(bits int) []byte {
	m := mask6(bits, true)[:8+(bits+7)/8]
	m[0] = byte(len(m))
	return m
}

// maskBits is how many bits a mask has.
func maskBits(mask []byte) int {
	n := 0
	for _, b := range mask {
		for ; b != 0; b <<= 1 {
			n++
		}
	}
	return n
}
