package emulator

// sosend uses so_pktheadroom as it stood at send time. udp_output
// updates it when the unicast output interface changes. udp6_output
// also sets it on a cached route. Disconnecting keeps the reservation.
// A legacy snapshot has neither the sender's cache nor a packet's copy.
type udpHeadroom uint8

const (
	udpRoomUnknown udpHeadroom = iota
	udpRoomNone
	udpRoomIPv4
	udpRoomIPv6
	udpRoomExternal // reserved space depends on the host route
)

const (
	udpIPv4Header = 20 + 8
	udpIPv6Header = 40 + 8
	loopHeader    = 4
)

// The mbuf may have space for all the headers without a reservation.
// sosend aligns inline data at the end, and starts clusters at the
// reserved offset. M_PREPEND allocates an extra mbuf if necessary.
// ip6_input joins chains strictly shorter than MCLBYTES after the
// loopback header is stripped (bsd/netinet6/ip6_input.c, udpbuf.c).
// limit(unmeasured): UDP charges on mcache kernels use XNU's ordinary 2K and 4K clusters without allocation failure or jumbo clusters.
// limit(diverge): Empty IPv4 sends use the measured separate header on all kernels. XNU 7195 also aligned empty datagrams at the end of the mbuf.
func (l mbufLayout) udpData(n, reserve int, older, multicast bool) int {
	size := n + reserve
	capacity, charge := l.dataBuffer(size)
	leading := reserve
	if size <= l.mhlen {
		leading = 0
		if n != 0 {
			leading = (l.mhlen - n) &^ 7
		}
	}
	if multicast {
		// ip_mloopback and ip6_mloopback copy the chain. The copy
		// cannot prepend into the sender's headroom. For IPv4,
		// m_pullup collects up to max_protohdr (tcp_init sets the
		// minimum to an IPv6 and TCP header). Empty sends keep
		// their separate empty mbuf. See udpgroupbuf.c.
		const protocolHeader = 40 + 20
		if older && n > 0 && n+udpIPv4Header <= min(protocolHeader, l.mhlen) {
			return l.size
		}
		leading = 0
	}
	if !older && leading < udpIPv6Header+loopHeader && n+udpIPv6Header < clusterSize {
		_, charge = l.dataBuffer(n + udpIPv6Header)
		return charge
	}
	charge *= max(1, (size+capacity-1)/capacity)
	if older && leading < udpIPv4Header || !older && leading < udpIPv6Header {
		charge += l.size
	}
	return charge
}

// udp_output and udp6_output round the IP, UDP and interface headers
// up to four bytes. ifnet_hdrlen is uint8_t and the BSD mbuf preamble
// is zero (bsd/net/if.c). A 14-byte Ethernet header left 44 bytes for
// the next send on the Mac, including when it went back to lo0.
const maxUDPReserve = (udpIPv6Header + 255 + 3) &^ 3

// A saved packet may predate the sender's reservation, or even the
// distinction between unicast and a looped multicast copy. Keep the
// range of possible charges. The exact answer often survives both gaps.
func (l mbufLayout) udpDataBounds(d udpDatagram) (least, most int) {
	n := len(d.data)
	include := func(reserve int) {
		cost := l.udpData(n, reserve, d.older, d.multicast)
		if least == 0 || cost < least {
			least = cost
		}
		most = max(most, cost)
		if d.legacyCopy {
			cost = l.udpData(n, reserve, d.older, true)
			least, most = min(least, cost), max(most, cost)
		}
	}
	switch d.headroom {
	case udpRoomNone:
		include(0)
	case udpRoomIPv4:
		include(udpIPv4Header + loopHeader)
	case udpRoomIPv6:
		include(udpIPv6Header + loopHeader)
	default:
		include(0)
		if d.headroom == udpRoomUnknown && !d.legacyCopy && !d.multicast {
			include(udpIPv4Header + loopHeader)
			include(udpIPv6Header + loopHeader)
		} else {
			// The guest that sent a packet in an old queue may have
			// closed. Its previous outside route cannot be ruled out.
			for r := udpIPv4Header; r <= maxUDPReserve; r += 4 {
				include(r)
			}
		}
	}
	return least, most
}

// The overhead contains the source address and, when requested by the
// kernel alone, the destination. Explicit options are in d.beside.
func udpHiddenDestination(overhead int) (int, bool) {
	switch overhead {
	case 16, 28: // sockaddr_in or sockaddr_in6
		return 0, true
	case 32: // IPv4 address and IP_RECVDSTADDR
		return 16, true
	case 48, 60: // mapped or native IPv6 with IPV6_PKTINFO
		return 32, true
	default:
		return 0, false
	}
}

// A datagram's byte count includes addresses and saved control data.
// Only the payload is reported by EVFILT_READ. Keep the two counts on
// enqueue and rebuild them from the packets when a snapshot is loaded.
func (d udpDatagram) bytes() int {
	return len(d.data) + d.overhead + len(d.stamp) + len(d.contStamp) + len(d.beside)
}

type udpQueue struct {
	waiting        []udpDatagram
	total, payload int
	charged        int // number of packets included in the memory bounds
	least, most    int
}

func (q *udpQueue) enqueuePacket(d udpDatagram) {
	q.waiting = append(q.waiting, d)
	q.total += d.bytes()
	q.payload += len(d.data)
}

func (q *udpQueue) queuedBytes() (total, payload int64) {
	return int64(q.total), int64(q.payload)
}

func (q *udpQueue) removePacket(m *Machine) {
	d := q.waiting[0]
	q.waiting[0] = udpDatagram{}
	q.waiting = q.waiting[1:]
	q.total -= d.bytes()
	q.payload -= len(d.data)
	if q.charged > 0 {
		least, most := m.localMbufs().udpChargeBounds(d)
		q.least -= least
		q.most -= most
		q.charged--
	}
}

// sbconcat_mbufs adds the address separately. ip_savecontrol and
// ip6_savecontrol pack the requested options and any hidden destination
// into the same control mbuf while they fit in MLEN.
func (l mbufLayout) udpChargeBounds(d udpDatagram) (least, most int) {
	if len(d.from) != 0 {
		// A card frame or a reassembled host packet arrives without
		// a local sender's reservation. Allow for the largest cluster
		// (M16KCLBYTES) per 2K segment, plus header, address and control.
		// limit(unmeasured): UDP ingress bounds use XNU m_allocpacket_internal for whole frames or reassembled host datagrams. Original fragments are unavailable.
		const jumbo = 16 << 10
		segments := (len(d.data) + maxUDPReserve + clusterSize - 1) / clusterSize
		return 2 * bufferLeast, 3*bufferMost + segments*(jumbo+bufferMost)
	}
	destination, ok := udpHiddenDestination(d.overhead)
	control := len(d.stamp) + len(d.contStamp) + len(d.beside) + destination
	if !l.known() || !ok || control > l.mlen {
		// At least an address and data. Leave room for a header,
		// control and a chain of either 2K or 4K clusters.
		clusters := (len(d.data) + maxUDPReserve + 4095) / 4096
		return 2 * bufferLeast, 3*bufferMost + clusters*(4096+2*bufferMost)
	}
	fixed := l.size
	if control != 0 {
		fixed += l.size
	}
	least, most = l.udpDataBounds(d)
	return fixed + least, fixed + most
}

// A single packet need not fetch the kernelcache unless the caller
// asks how much memory it takes. Extend the counts only as needed.
func (q *udpQueue) accountPackets(m *Machine) {
	for q.charged < len(q.waiting) {
		least, most := m.localMbufs().udpChargeBounds(q.waiting[q.charged])
		q.least += least
		q.most += most
		q.charged++
	}
}

func (m *Machine) udpQueueMemory(u *udp) (int, bool) {
	u.accountPackets(m)
	return u.least, u.least == u.most
}

// sbconcat_mbufs compares the incoming record's byte count with both
// remaining budgets before sballoc charges the record. The final mbuf
// may therefore put the queue over its memory limit (udpqueue.c).
func (u *udp) packetFits(m *Machine, d udpDatagram) (fits, known bool) {
	need := d.bytes()
	if u.total+need > int(u.takes) {
		return false, true
	}
	u.accountPackets(m)
	budget := 8*int(u.takes) - need
	switch {
	case u.least > budget:
		return false, true
	case u.most <= budget:
		return true, true
	default:
		return false, false
	}
}
