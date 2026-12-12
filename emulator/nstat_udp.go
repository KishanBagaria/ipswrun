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
	excluded := s.proto.(*kernControl).nstat.Excluded
	byRef := make(map[uint64]uint64)
	for id, source := range refs {
		if (all || source == ref) && excluded&(1<<p.m.nstatSources[id]) == 0 {
			byRef[source] = id
		}
	}
	if !all && len(byRef) == 0 {
		return eNOENT
	}
	if len(byRef)*reportSize > 4096 { // NSTAT_MAX_MSG_SIZE
		p.controlStops(s, "network counts spanning multiple messages", nil)
		return eNOSYS
	}
	tag := context
	if all {
		tag = 0
	}
	var reports []byte
	for _, source := range slices.Backward(slices.Sorted(maps.Keys(byRef))) {
		id := byRef[source]
		msg := make([]byte, reportSize)
		copy(msg, le64(tag))
		copy(msg[8:], le32(10004, reportSize))
		copy(msg[16:], le64(source))
		switch provider := p.m.nstatSources[id]; {
		case provider == nstatUDP && !p.m.cfg.Network && !p.m.udpCounts[id].Multicast:
			// IFNET_COUNT_TYPE classifies loopback as untracked.
			c := p.m.udpCounts[id]
			copy(msg[32:], le64(c.RxPackets, c.RxBytes, c.TxPackets, c.TxBytes))
		case provider == nstatTCP && !p.m.cfg.Network && p.m.nstatIdleTCP(id):
			// nstat_tcp_counts takes t_rttvar directly. TCP_INFO reports
			// it shifted down by TCP_RTTVAR_SHIFT (tcp_usrreq.c).
			le.PutUint32(msg[140:], tcpInitialRTTVar<<4)
		default:
			p.controlStops(s, "network counts outside isolated unicast UDP or idle TCP", []uint64{source})
			return eNOSYS
		}
		reports = append(reports, msg...)
	}
	if len(reports) != 0 {
		p.nstatQueue(s, reports)
	}
	if all {
		p.nstatQueue(s, append(le64(context), le32(0, 16)...))
	}
	return 0
}

// Before SYN_SENT, nstat_tcp_counts has no connection attempts, payload
// or RTT samples. Accepted connections have their own source. A queued
// connection with no descriptor is never treated as an idle socket.
func (m *Machine) nstatIdleTCP(id uint64) bool {
	for _, p := range m.procs {
		for _, f := range p.fds {
			if fd, ok := f.(*socketFD); ok && fd.sock.pair != nil && fd.sock.pair.id == id {
				t := fd.sock.tcpProto()
				return t != nil && t.host == nil && (t.state == tcpFresh || t.state == tcpListening)
			}
		}
	}
	return false
}
