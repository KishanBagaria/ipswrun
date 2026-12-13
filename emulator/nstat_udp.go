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

const nstatContinuation = 1 << 1

// nstat_client_begin_query shares the sequence across query kinds. When
// a fragment replaces an unfinished query, nstat_send_error sends a bare
// error for the old context before any reply to the new one.
func (p *Process) nstatBeginQuery(s *socket, context uint64, flags uint16) bool {
	if flags&nstatContinuation == 0 {
		return false
	}
	w := &s.proto.(*kernControl).nstat
	if context != w.Context {
		if w.Context != 0 {
			p.nstatQueue(s, append(le64(w.Context), le32(1, 24, eAGAIN, 0)...))
		}
		w.Context = context
		w.Sequence++
	}
	return true
}

// nstat_client_handle_query_request. Individual reports echo the context.
// An all-source poll sends the latest additions first, aggregating reports
// with zero context and finishing with one success carrying the caller's tag.
func (p *Process) nstatCounts(s *socket, ref, context uint64, flags uint16) uint32 {
	const reportSize = 144 // nstat_msg_src_counts, including 112 bytes of nstat_counts
	all := ref == ^uint64(0)
	w := &s.proto.(*kernControl).nstat
	partial := p.nstatBeginQuery(s, context, flags)
	byRef := make(map[uint64]uint64)
	for id, source := range w.Refs {
		// Both client and source sequences start at zero. This also
		// handles a first continuation request with a zero context.
		if all && partial && w.Seen[source] == w.Sequence {
			continue
		}
		if (all || source == ref) && w.Excluded&(1<<p.m.nstatSources[id]) == 0 {
			byRef[source] = id
		}
	}
	if !all && len(byRef) == 0 {
		return eNOENT
	}
	tag := context
	sources := slices.Sorted(maps.Keys(byRef))
	var replyFlags uint16
	if all {
		tag = 0
		if partial {
			// XNU breaks on reaching QUERY_CONTINUATION_SRC_COUNT,
			// even if that source is the last or reports zero bytes.
			limit := 100
			if p.cache.Platform.Embedded() {
				limit = 50
			}
			if len(sources) >= limit {
				sources = sources[len(sources)-limit:]
				replyFlags = nstatContinuation
			}
		}
	}
	var reports []byte
	for _, source := range slices.Backward(sources) {
		id := byRef[source]
		msg := make([]byte, reportSize)
		copy(msg, le64(tag))
		copy(msg[8:], le32(10004, reportSize))
		copy(msg[16:], le64(source))
		provider := p.m.nstatSources[id]
		switch {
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
		if partial {
			if w.Seen == nil {
				w.Seen = make(map[uint64]uint64)
			}
			w.Seen[source] = w.Sequence
		}
		// nstat_client_send_counts returns EAGAIN for an individual
		// zero-byte source. An all-source poll skips it and continues.
		if w.Nonzero&(1<<provider) != 0 && le.Uint64(msg[40:]) == 0 && le.Uint64(msg[56:]) == 0 {
			if !all {
				return eAGAIN
			}
			continue
		}
		reports = append(reports, msg...)
	}
	// nstat_accumulate_msg allocates one NSTAT_MAX_MSG_SIZE (4096)
	// cluster at a time and flushes before splitting a record. A single
	// query can deliver several datagrams before the one success reply.
	const batch = (4096 / reportSize) * reportSize
	for chunk := range slices.Chunk(reports, batch) {
		p.nstatQueue(s, chunk)
	}
	if all {
		if replyFlags == 0 {
			w.Context = 0
		}
		header := append(le64(context), le32(0)...)
		p.nstatQueue(s, append(header, le16(16, replyFlags)...))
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
