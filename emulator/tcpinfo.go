package emulator

import (
	"crypto/md5"
	"crypto/rand"
)

// The two PCBs have separate initial sequence numbers, flow IDs and
// traffic counters. They outlive the connection, including a reset.
// As measured on macOS 27.3.1 (conninfo.c), SYNs and pure ACKs count
// towards neither packet total. A FIN counts only on the receiving side.
type tcpFlow struct {
	ID, ISN            uint32
	Passive            bool
	TxPackets, TxBytes uint64
	RxPackets, RxBytes uint64
	RTTVar             uint32 // fixed point, TCP_RTTVAR_SHIFT = 4
}

// flowidns_allocate_flowid gives a socket a random ID in the INPCB
// domain (the top two bits are 10), retrying collisions.
func (m *Machine) tcpFlowID() uint32 {
retry:
	for {
		id := randomBits(30) | 2<<30
		for _, src := range m.nstatSources {
			if src.provider == nstatTCP && src.sock != nil && src.sock.tcpProto().flow.ID == id {
				continue retry
			}
		}
		return id
	}
}

// tcp_new_isn hashes the foreign and local ports and addresses in network
// order with a per-boot secret, then adds the uptime in units of 128 ns.
func (m *Machine) tcpNewFlow(t *tcp, remoteLinkLocal, passive bool) {
	if m.tcpSecret == [32]byte{} {
		rand.Read(m.tcpSecret[:])
	}
	far, local := t.named(t.far, false, false, remoteLinkLocal), t.named(t.port, false, false, t.linkLocal)
	key := append([]byte(nil), far[2:4]...)
	key = append(key, local[2:4]...)
	for _, addr := range [][]byte{far, local} {
		switch {
		case !t.six:
			key = append(key, addr[4:8]...)
		case t.mapped:
			key = append(key, addr[20:24]...)
		default:
			key = append(key, addr[8:24]...)
		}
	}
	hash := md5.Sum(append(key, m.tcpSecret[:]...))
	uptime := m.clock.now().Sub(m.clock.boot)
	t.flow = tcpFlow{ID: m.tcpFlowID(), ISN: le.Uint32(hash[:]) + uint32(uptime>>7), Passive: passive}
	if t.state == tcpConnected {
		t.flow.RTTVar = 1 << 3 // tcp_xmit_timer's first sample, half of one millisecond
	}
}

// Count bytes as they cross the loopback, not as they enter a send
// queue or leave a receive queue. No retransmission or ACK delay occurs
// here. tcp_xmit_timer rounds a sub-millisecond sample up to 1 ms and
// reduces the variance by a quarter on each subsequent sample.
// limit(diverge): Loopback acknowledges each delivered segment immediately. RTT, packet counts, congestion and receive windows can differ with delayed ACKs, coalescing and buffer growth on a Mac.
func (t *tcp) delivered(peer *tcp, n int) {
	if t.host != nil {
		return
	}
	packets := uint64((n + t.segment() - 1) / t.segment())
	t.flow.TxBytes += uint64(n)
	t.flow.TxPackets += packets
	peer.flow.RxBytes += uint64(n)
	peer.flow.RxPackets += packets
	for ; packets > 0 && t.flow.RTTVar >= 4; packets-- {
		t.flow.RTTVar -= t.flow.RTTVar >> 2
	}
}

// tcpMetrics is the common part of tcp_fill_info, tcp_connection_fill_info
// and nstat_tcp_counts. A refused SYN retains its sequence number and
// unacknowledged byte but never negotiates options or samples an RTT.
type tcpMetrics struct {
	state, options, scale, mss, cwnd          uint32
	rcv, snd, queued, next, peerNext, ifindex uint32
	rtt, rttvar, serverECN                    uint32
	unacked, pacing                           uint64
}

const tcpSsthresh = 65535 << 14 // TCP_MAXWIN << TCP_MAX_WINSHIFT

func (m *Machine) tcpMetrics(s *socket) (tcpMetrics, bool) {
	t := s.tcpProto()
	if t == nil || t.host != nil {
		return tcpMetrics{}, false
	}
	f := t.flow
	v := tcpMetrics{options: 2, mss: 512, rttvar: tcpInitialRTTVar << 4, serverECN: 1}
	if t.six {
		v.mss = 1024
	}
	v.cwnd = 10 * v.mss
	if t.port != 0 && !t.any {
		v.ifindex = 1
	}
	switch t.state {
	case tcpFresh, tcpListening:
		v.state = uint32(truth(t.state == tcpListening))
		return v, true
	case tcpRefused, tcpConnected, tcpDropped:
		if f.ID == 0 { // an older snapshot has no sequence or counter history
			return tcpMetrics{}, false
		}
	default:
		return tcpMetrics{}, false
	}
	v.next = f.ISN + 1 + uint32(f.TxBytes) + uint32(truth(t.ended))
	if t.state == tcpRefused {
		v.rcv, v.unacked = 65535, 1
		return v, true
	}
	if s.peer == nil || s.peer.tcpProto() == nil || s.peer.tcpProto().flow.ID == 0 {
		return tcpMetrics{}, false // the peer's sequence history is required too
	}
	peer := s.peer.tcpProto()
	v.peerNext = peer.flow.ISN + 1 + uint32(f.RxBytes) + uint32(truth(peer.ended))
	switch {
	case t.state == tcpDropped || m.tcpOver(t):
		v.state = 0 // CLOSED
	case !t.waits.IsZero():
		v.state = 10 // TIME_WAIT
	case t.ended:
		v.state = 9 // FIN_WAIT_2
	case t.ending && peer.ended:
		v.state = 8 // LAST_ACK
	case t.ending:
		v.state = 6 // FIN_WAIT_1
	case peer.ended:
		v.state = 5 // CLOSE_WAIT
	default:
		v.state = 4 // ESTABLISHED
	}
	v.options, v.scale, v.mss = 7, 6, uint32(t.segment()) // timestamps, SACK, window scaling
	v.rtt, v.rttvar = 1, f.RTTVar
	if f.Passive {
		v.serverECN = 3 // tcp_connection_server_no_ecn_requested
	}
	// tcp_cubic_ack_rcvd in slow start, including the passive SYN-ACK
	// and our FIN. tcp_update_pacer_state uses twice cwnd / srtt.
	acked := f.TxBytes + uint64(truth(f.Passive)+truth(t.ended))
	v.cwnd = uint32(min(10*uint64(v.mss)+acked, 65535<<v.scale))
	v.pacing = 2 * uint64(v.cwnd) * 1000 / uint64(v.rtt)
	v.queued = uint32(len(t.out)) + t.resetBytes
	// tcp_output rounds the advertised free space up to a scale unit.
	window := func(n int) uint32 {
		mask := uint32(1<<v.scale) - 1
		return (uint32(max(0, n)) + mask) &^ mask
	}
	v.rcv, v.snd = window(t.takes()-len(s.data)), window(peer.takes()-len(s.peer.data))
	return v, true
}

// TCP_INFO is also the CIAUX_TCP payload of SIOCGCONNINFO. Its counters
// are packed at four-byte alignment. TCP_CONNECTION_INFO has a different
// order and eight-byte alignment. See tcp_private.h and tcp.h.
func (m *Machine) tcpInfo(s *socket, option uint64) ([]byte, bool) {
	t := s.tcpProto()
	whole := option == 0x200
	if t.host != nil {
		// The host's socket is there even while connecting. Preserve its
		// final answer on close, including a refusal or a reset.
		said := t.host.said[truth(!whole)]
		if !t.host.gone {
			size := 112
			if whole {
				size = 424
			}
			t.host.raw.Control(func(fd uintptr) { said = hostTCPInfo(int(fd), int(option), size) })
		}
		return said, said != nil
	}
	v, ok := m.tcpMetrics(s)
	if !ok {
		return nil, false
	}
	f := t.flow
	if !whole {
		b := le32(v.state|v.scale<<8|v.scale<<16, v.options, 0, 0,
			v.mss, tcpSsthresh, v.cwnd, v.snd, v.queued, v.rcv, v.rtt, v.rtt, v.rttvar>>4, 0)
		return append(b, le64(f.TxPackets, f.TxBytes, 0, f.RxPackets, f.RxBytes, 0, 0)...), true
	}
	b := make([]byte, 424)
	copy(b, le32(v.state|v.options<<8|v.scale<<16|v.scale<<24, 0, 0,
		v.mss, v.mss, v.rtt, v.rtt, v.rttvar>>4, v.rtt, tcpSsthresh, v.cwnd,
		v.rcv, v.snd, v.next, v.peerNext, v.ifindex, v.queued))
	copy(b[68:], le64(f.TxPackets, f.TxBytes, 0, v.unacked, f.RxPackets, f.RxBytes))
	if f.ID != 0 {
		le.PutUint32(b[244:], 1<<20) // tcpi_local_peer
	}
	le.PutUint32(b[280:], f.ID)
	copy(b[292:], le32(v.rtt, 1, v.serverECN)) // receiver's smoothed RTT and both AccECN states
	copy(b[408:], le64(v.pacing, ^uint64(0)))
	return b, true
}
