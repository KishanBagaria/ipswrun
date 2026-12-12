package emulator

import (
	"maps"
	"slices"
)

type udpCounters struct {
	RxPackets, RxBytes, TxPackets, TxBytes uint64
	Multicast                              bool
}

// limit(unmeasured): UDP counts follow XNU udp_usrreq.c, udp6_usrreq.c and udp6_output.c. Native tests do not subscribe to traffic.
// The counters belong to the socket even before a subscription. IP and UDP
// headers are stripped before INP_ADD_RXSTAT, and sbappendaddr can subsequently
// lose the packet. INP_ADD_TXSTAT counts successful sends even with no receiver.
func (m *Machine) nstatDatagram(sender, receiver *socket, size int) {
	if m.udpCounts == nil {
		m.udpCounts = make(map[uint64]udpCounters)
	}
	tx := m.udpCounts[sender.pair.id]
	tx.TxPackets++
	tx.TxBytes += uint64(size)
	m.udpCounts[sender.pair.id] = tx
	if receiver != nil {
		rx := m.udpCounts[receiver.pair.id]
		rx.RxPackets++
		rx.RxBytes += uint64(size)
		m.udpCounts[receiver.pair.id] = rx
	}
}

func (m *Machine) nstatMulticast(s *socket) {
	if m.udpCounts == nil {
		m.udpCounts = make(map[uint64]udpCounters)
	}
	c := m.udpCounts[s.pair.id]
	c.Multicast = true
	m.udpCounts[s.pair.id] = c
}

// nstat_client_handle_query_request. Individual reports echo the context.
// An all-source poll sends the latest additions first, aggregating reports
// with zero context and finishing with one success carrying the caller's tag.
func (p *Process) nstatCounts(s *socket, refs map[uint64]uint64, ref, context uint64) uint32 {
	const reportSize = 144 // nstat_msg_src_counts, including 112 bytes of nstat_counts
	all := ref == ^uint64(0)
	if all && len(refs)*reportSize > 4096 { // NSTAT_MAX_MSG_SIZE
		p.controlStops(s, "network counts spanning multiple messages", nil)
		return eNOSYS
	}
	byRef := make(map[uint64]uint64)
	for id, source := range refs {
		if all || source == ref {
			byRef[source] = id
		}
	}
	if len(byRef) == 0 {
		return eNOENT
	}
	tag := context
	if all {
		tag = 0
	}
	var reports []byte
	for _, source := range slices.Backward(slices.Sorted(maps.Keys(byRef))) {
		id := byRef[source]
		c := p.m.udpCounts[id]
		if p.m.nstatSources[id] != nstatUDP || c.Multicast || p.m.cfg.Network {
			p.controlStops(s, "network counts outside isolated unicast UDP", []uint64{source})
			return eNOSYS
		}
		// IFNET_COUNT_TYPE classifies loopback as untracked: only totals,
		// no cellular, Wi-Fi or wired bytes, and no TCP-specific counters.
		msg := make([]byte, reportSize)
		copy(msg, le64(tag))
		copy(msg[8:], le32(10004, reportSize))
		copy(msg[16:], le64(source))
		copy(msg[32:], le64(c.RxPackets, c.RxBytes, c.TxPackets, c.TxBytes))
		reports = append(reports, msg...)
	}
	p.nstatQueue(s, reports)
	if all {
		p.nstatQueue(s, append(le64(context), le32(0, 16)...))
	}
	return 0
}
