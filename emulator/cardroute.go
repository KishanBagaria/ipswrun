package emulator

import "slices"

// The machine's routes of the Internet beyond the loopback, on a machine with a network card
// (cardnet.go): those the kernel makes for an address given to the card's interface (rtinit:
// one to its subnet, by the interface as a link, that clones a route for each neighbour), and
// those root asks for by a routing socket (RTM_ADD) and takes away (RTM_DELETE). Each is told
// to the routing sockets as the kernel's rt_msg1 tells it: a struct rt_msghdr and the addresses
// it has, each but the last rounded to four bytes, the mask as the kernel's tree keeps it.
// What is asked of them (RTM_GET) is cardRouteGet's.
//
// The loopback's routes are those of routesocket.go and are not in this table.

type route4 struct {
	dst, mask [4]byte
	gateway   []byte // a sockaddr: of the Internet, or the interface as a link
	flags     uint32
	ifp       *kextIfnet
	ifa       [4]byte
	expire    int32 // rmx_expire: when an interface's route was made, as the calendar has it
}

const (
	rtfGateway   = 0x2
	rtfHost      = 0x4
	rtfDone      = 0x40
	rtfStatic    = 0x800
	rtfIfScope   = 0x1000000
	rtfMulticast = 0x800000 // RTF_MULTICAST
	rtfGlobal    = 0x40000000
	rtfCondemned = 0x2000000
	rtfProxy     = 0x8000000
	rtfPRCloning = 0x10000

	rtaDst, rtaGateway, rtaNetmask, rtaGenmask, rtaIfp, rtaIfa = 0x1, 0x2, 0x4, 0x8, 0x10, 0x20
)

// rnMask is a mask as the kernel's tree keeps it and a routing message gives it: its length to
// its last byte that is not zero, the family and port all ones.
func rnMask(mask [4]byte) []byte {
	n := 4
	for n > 0 && mask[n-1] == 0 {
		n--
	}
	return append([]byte{byte(4 + n), 0xff, 0xff, 0xff}, mask[:n]...)
}

// routeMsg1 is a message of a route to the routing sockets: the header, then each address, all
// but the last rounded to four bytes (rt_msg1).
func routeMsg1(head []byte, addrs ...[]byte) []byte {
	m := slices.Clone(head)
	for k, a := range addrs {
		m = append(m, a...)
		if k < len(addrs)-1 {
			for len(m)%4 != 0 {
				m = append(m, 0)
			}
		}
	}
	le.PutUint16(m, uint16(len(m)))
	return m
}

// cardLink is the interface as a route's gateway: a sockaddr_dl of its number and kind alone.
func cardLink(i *kextIfnet) []byte {
	b := make([]byte, 20)
	b[0], b[1], b[4] = 20, 18, i.typ
	le.PutUint16(b[2:], uint16(i.index))
	return b
}

// routeHead is a struct rt_msghdr of a route of the interface.
func routeHead(kind byte, r *route4, addrs uint32) []byte {
	h := routeMessageHead(92, kind, r.flags, addrs)
	if r.ifp != nil {
		le.PutUint16(h[4:], uint16(r.ifp.index))
	}
	return h
}

// addInterfaceRoute is rtinit of an address given to the interface: the route to its subnet,
// by the interface as a link, which clones (RTF_CLONING), told as measured of a feth interface
// (RTM_ADD, by no process, of where to, by what and the mask). It says whether it was made:
// one there already (EEXIST) is not.
func (m *Machine) addInterfaceRoute(p *Process, i *kextIfnet, a cardAddr4) bool {
	if m.findRoute4(a.subnet(), a.mask, nil) != nil {
		return false
	}
	r := &route4{dst: a.subnet(), mask: a.mask, gateway: cardLink(i), flags: rtfUp | rtfCloning, ifp: i, ifa: a.addr, expire: m.routeMadeAt()}
	m.routes4 = append(m.routes4, r)
	p.routeMessage(domainInternet, routeMsg1(routeHead(1, r, rtaDst|rtaGateway|rtaNetmask), sockaddrIn(r.dst), r.gateway, rnMask(r.mask)))
	return true
}

// removeInterfaceRoute is rtinit of an address taken away: its subnet's route goes, told as
// condemned (RTM_DELETE).
func (m *Machine) removeInterfaceRoute(p *Process, i *kextIfnet, a cardAddr4) {
	r := m.findRoute4(a.subnet(), a.mask, nil)
	if r == nil || r.ifp != i {
		return
	}
	m.routes4 = slices.DeleteFunc(m.routes4, func(x *route4) bool { return x == r })
	r.flags = r.flags&^rtfUp | rtfCondemned // as rtrequest leaves it, as measured
	p.routeMessage(domainInternet, routeMsg1(routeHead(2, r, rtaDst|rtaGateway|rtaNetmask), sockaddrIn(r.dst), r.gateway, rnMask(r.mask)))
}

// routeMadeAt is the expiry the kernel gives a route by a link as it is made (rt_setexpire of
// the time since boot, at least a second): the calendar's second then.
func (m *Machine) routeMadeAt() int32 {
	return int32(max(m.clock.wall().Unix(), m.clock.reportedBoot().Unix()+1))
}

// findRoute4 is the route to exactly that destination and mask, scoped to an interface or not.
func (m *Machine) findRoute4(dst, mask [4]byte, scope *kextIfnet) *route4 {
	for _, r := range m.routes4 {
		if r.dst == dst && r.mask == mask && (r.flags&rtfIfScope == 0) == (scope == nil) && (scope == nil || r.ifp == scope) {
			return r
		}
	}
	return nil
}

// lookupRoute4 is the route a destination falls in, the most specific of the unscoped ones.
func (m *Machine) lookupRoute4(dst [4]byte) *route4 {
	var best *route4
	bits := -1
	for _, r := range m.routes4 {
		if r.flags&rtfIfScope != 0 {
			continue
		}
		in, n := true, 0
		for k := range dst {
			in = in && dst[k]&r.mask[k] == r.dst[k]
			for b := r.mask[k]; b != 0; b <<= 1 {
				n++
			}
		}
		if in && n > bits {
			best, bits = r, n
		}
	}
	return best
}

// routeAddresses are the addresses of a routing message by the bits that say which it has,
// each rounded to four bytes.
func routeAddresses(data []byte, which uint32) map[uint32][]byte {
	out := map[uint32][]byte{}
	at := 92
	for bit := uint32(1); bit < 0x100 && at < len(data); bit <<= 1 {
		if which&bit == 0 {
			continue
		}
		n := int(data[at])
		if at+max(n, 1) > len(data) {
			break
		}
		out[bit] = data[at : at+n]
		at += roundup4(n)
	}
	return out
}

// cardRouteSend is a message written to a routing socket on a machine with a card, of a route
// beyond the loopback: RTM_ADD and RTM_DELETE of the Internet's, as route_output does them, by
// root (a user is refused, EPERM). False is a message that is not of these.
func (p *Process) cardRouteSend(writer *socket, data []byte) (int64, bool) {
	kind := data[3]
	if kind != 1 && kind != 2 {
		return 0, false
	}
	addrs := routeAddresses(data, le.Uint32(data[12:]))
	dst := addrs[rtaDst]
	if len(dst) < 8 || dst[1] != domainInternet || dst[4] == 127 {
		return 0, false
	}
	told := slices.Clone(data)
	if p.uid != 0 {
		le.PutUint32(told[24:], ePERM)
		p.routeReply(writer, 0, told)
		return -ePERM, true
	}
	le.PutUint32(told[16:], uint32(p.pid))
	flags := le.Uint32(data[8:])
	var mask [4]byte
	switch m := addrs[rtaNetmask]; {
	case flags&rtfHost != 0:
		mask = [4]byte{255, 255, 255, 255}
	case len(m) > 4:
		copy(mask[:], m[4:min(len(m), 8)])
	case m != nil:
	default:
		mask = [4]byte{255, 255, 255, 255}
	}
	var dest [4]byte
	for k := range dest {
		dest[k] = dst[4+k] & mask[k]
	}
	var scope *kextIfnet
	if flags&rtfIfScope != 0 {
		if scope = p.m.cardIndexed(uint32(le.Uint16(data[4:]))); scope == nil {
			p.unimplemented("a route scoped to an interface that is not the card's", []uint64{uint64(le.Uint16(data[4:]))})
			return -eNOSYS, true
		}
	}
	fail := func(errno int64) (int64, bool) {
		le.PutUint32(told[24:], uint32(errno))
		p.routeReply(writer, 0, told)
		return -errno, true
	}
	if kind == 2 {
		r := p.m.findRoute4(dest, mask, scope)
		if r == nil {
			return fail(eSRCH)
		}
		p.m.routes4 = slices.DeleteFunc(p.m.routes4, func(x *route4) bool { return x == r })
		r.flags = r.flags&^rtfUp | rtfCondemned
		p.routeReply(writer, domainInternet, routeReport(data, r, le.Uint32(data[12:])))
		if dest == ([4]byte{}) {
			p.m.necpUpdateAll()
		}
		return int64(len(data)), true
	}
	if p.m.findRoute4(dest, mask, scope) != nil {
		return fail(eEXIST)
	}
	gw := addrs[rtaGateway]
	r := &route4{dst: dest, mask: mask, flags: flags &^ rtfDone, gateway: slices.Clone(gw)}
	if dest == ([4]byte{}) && flags&rtfHost == 0 {
		r.flags |= rtfGlobal // a default route may lead to the Internet (rtrequest)
	}
	// in_addroute: a route to a group is a multicast one, and one to a network that does not
	// clone clones by protocol.
	if dest[0]&0xf0 == 0xe0 {
		r.flags |= rtfMulticast
	}
	if r.flags&(rtfHost|rtfCloning|rtfMulticast) == 0 {
		r.flags |= rtfPRCloning
	}
	switch {
	case len(gw) >= 8 && gw[1] == 18: // the interface as a link
		r.ifp = p.m.cardIndexed(uint32(le.Uint16(gw[2:])))
		if r.ifp == nil {
			p.unimplemented("a route by a link that is not the card's interface", nil)
			return -eNOSYS, true
		}
		// arp_rtrequest of a route by the link: one to a network clones (but one to all), and
		// one that clones is by the interface as a link of no address, made now.
		if flags&rtfGateway == 0 {
			if flags&rtfHost == 0 && mask != [4]byte{255, 255, 255, 255} {
				r.flags |= rtfCloning
			}
			if r.flags&rtfCloning != 0 {
				r.gateway, r.expire = cardLink(r.ifp), p.m.routeMadeAt()
			}
		}
	case len(gw) >= 8 && gw[1] == domainInternet:
		g := [4]byte(gw[4:8])
		via := scope
		if via == nil {
			if on := p.m.lookupRoute4(g); on != nil && on.flags&rtfGateway == 0 {
				via = on.ifp
			}
		}
		if via == nil {
			return fail(eNETUNREACH)
		}
		r.ifp = via
		// rt_setgate: the gateway's own route, which the kernel clones for it, is scoped to the
		// interface, and the gateway is given its scope (as measured of the VM's default route).
		if flags&rtfGateway != 0 && len(r.gateway) >= 12 {
			le.PutUint32(r.gateway[8:], via.index)
		}
	default:
		p.unimplemented("a route whose gateway is neither an address of the Internet nor a link", nil)
		return -eNOSYS, true
	}
	if ifa := addrs[rtaIfa]; len(ifa) >= 8 && ifa[1] == domainInternet {
		r.ifa = [4]byte(ifa[4:8])
	} else if len(r.ifp.in4) > 0 {
		r.ifa = r.ifp.in4[0].addr
	}
	p.m.routes4 = append(p.m.routes4, r)
	told[8] |= rtfDone
	p.routeReply(writer, domainInternet, told)
	if dest == ([4]byte{}) { // a default route: the kernel updates every NECP client (rtrequest_common_locked)
		p.m.necpUpdateAll()
	}
	return int64(len(data)), true
}

// routeReport is what route_output tells of a route deleted (its report): the request's header
// with the route's flags and interface, done, and the route's own addresses (where to, by what,
// its mask, and its interface as a link and its address where the request asked for either),
// each rounded to four bytes (rt_msg2).
// limit(unmeasured): the route's metrics (rt_getmetrics) are left as the request had them; a route here keeps none
func routeReport(request []byte, r *route4, asked uint32) []byte {
	h := slices.Clone(request[:92])
	le.PutUint32(h[8:], r.flags|rtfDone)
	addrs := uint32(rtaDst | rtaGateway | rtaNetmask)
	body := [][]byte{sockaddrIn(r.dst), r.gateway, rnMask(r.mask)}
	if r.ifp != nil {
		le.PutUint16(h[4:], uint16(r.ifp.index))
		if asked&(rtaIfp|rtaIfa) != 0 {
			addrs |= rtaIfp | rtaIfa
			body = append(body, (*Process)(nil).linkAddress(r.ifp), sockaddrIn(r.ifa))
		}
	}
	le.PutUint32(h[12:], addrs)
	for _, a := range body {
		h = append(h, a...)
		for len(h)%4 != 0 {
			h = append(h, 0)
		}
	}
	le.PutUint16(h, uint16(len(h)))
	return h
}

// cardRouteGet is RTM_GET (or RTM_GET_SILENT) of an address of the Internet beyond the loopback
// on a machine with a card: the route it falls in, not cloned, its header and addresses as
// route_output tells them (rt_msg2, each rounded to four bytes), as measured on the VM's en0 of
// its broadcast address, a neighbour's, its own and one beyond (macOS 27.2): where to and by
// what, the mask as the tree keeps it, and the interface as a link and its address where they
// were asked. With a mask (route get default), it is the route of exactly that destination and
// mask, unscoped (rtalloc of a mask). It is false of an address the loopback's routes answer.
// limit(divergence): there are no neighbours' routes (ARP entries), so the router and the broadcast address are answered by the subnet's route, where the VM answers them by their own
func (p *Process) cardRouteGet(data, addr []byte, want uint32) ([]byte, int64, bool) {
	// Of the flags route_output looks only at RTF_PROXY (EINVAL) and RTF_IFSCOPE, whose lookup
	// on one interface was not modelled and stops.
	if len(addr) < 16 || addr[0] != 16 || addr[1] != domainInternet || addr[4] == 127 || want&^uint32(rtaDst|rtaNetmask|rtaIfp|rtaIfa) != 0 ||
		le.Uint32(data[8:])&rtfIfScope != 0 {
		return nil, 0, false
	}
	if le.Uint32(data[8:])&rtfProxy != 0 {
		return nil, eINVAL, true
	}
	dst := [4]byte(addr[4:8])
	r := p.m.lookupRoute4(dst)
	if want&rtaNetmask != 0 {
		m := routeAddresses(data, want)[rtaNetmask]
		var mask [4]byte
		if len(m) > 4 {
			copy(mask[:], m[4:min(len(m), 8)])
		}
		for k := range dst {
			dst[k] &= mask[k]
		}
		r = p.m.findRoute4(dst, mask, nil)
	}
	if r == nil {
		return nil, eSRCH, true
	}
	h := slices.Clone(data[:92])
	h[3] = 4
	le.PutUint32(h[8:], r.flags|rtfDone)
	clear(h[36:92])
	addrs := uint32(rtaDst | rtaGateway)
	body := [][]byte{sockaddrIn(r.dst), r.gateway}
	if r.flags&rtfHost == 0 {
		addrs |= rtaNetmask
		mask := rnMask(r.mask)
		if r.mask == ([4]byte{}) {
			// The tree's mask of none, which rtm_scrub trims to nothing: of sa_len 0, in four
			// bytes, as a lookup that fell to the default route was answered on macOS 27.2.
			mask = []byte{0, 0, 0, 0}
		}
		body = append(body, mask)
	}
	if r.ifp != nil {
		le.PutUint16(h[4:], uint16(r.ifp.index))
		le.PutUint32(h[40:], r.ifp.mtu)
		le.PutUint32(h[48:], uint32(r.expire))
		if want&(rtaIfp|rtaIfa) != 0 {
			addrs |= rtaIfp | rtaIfa
			body = append(body, (*Process)(nil).linkAddress(r.ifp), sockaddrIn(r.ifa))
		}
	}
	le.PutUint32(h[12:], addrs)
	for _, a := range body {
		h = append(h, a...)
		for len(h)%4 != 0 {
			h = append(h, 0)
		}
	}
	le.PutUint16(h, uint16(len(h)))
	return h, 0, true
}
