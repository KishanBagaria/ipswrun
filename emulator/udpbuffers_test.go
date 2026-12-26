package emulator

import "testing"

func TestUDPMemoryAdmission(t *testing.T) {
	m := &Machine{mbufs: layoutFor(288, 288)}
	u := &udp{takes: 132}
	first := udpDatagram{older: true, overhead: 16, data: []byte{1}, headroom: udpRoomNone}
	next := udpDatagram{older: true, overhead: 32, data: []byte{2}, headroom: udpRoomIPv4}
	u.enqueuePacket(first)
	if fits, known := u.packetFits(m, next); fits || !known {
		t.Fatalf("one byte short of memory: fits=%t known=%t", fits, known)
	}
	u.takes++
	if fits, known := u.packetFits(m, next); !fits || !known {
		t.Fatalf("space for last packet: fits=%t known=%t", fits, known)
	}
	u.enqueuePacket(next)
	if fits, known := u.packetFits(m, next); fits || !known {
		t.Fatalf("over budget: fits=%t known=%t", fits, known)
	}
	if bytes, payload := u.queuedBytes(); bytes != 50 || payload != 2 {
		t.Fatalf("bytes = %d, payload = %d", bytes, payload)
	}
	if cost, ok := m.udpQueueMemory(u); !ok || cost != 2560 {
		t.Fatalf("memory = %d known=%t", cost, ok)
	}
	u.removePacket(m)
	if cost, ok := m.udpQueueMemory(u); !ok || cost != 1536 {
		t.Fatalf("after read: memory = %d known=%t", cost, ok)
	}
	u.removePacket(m)
	if u.charged != 0 || u.least != 0 || u.most != 0 || u.total != 0 || u.payload != 0 {
		t.Fatalf("drained: %+v", u.udpQueue)
	}
}

func TestUDPUnknownCharge(t *testing.T) {
	m := &Machine{mbufs: layoutFor(288, 288)}
	u := &udp{takes: udpTakes}
	unknown := udpDatagram{older: true, overhead: 16, data: []byte{1}, headroom: udpRoomExternal}
	known := udpDatagram{older: true, overhead: 32, data: []byte{2}, headroom: udpRoomIPv4}
	u.enqueuePacket(unknown)
	u.enqueuePacket(known)
	if _, ok := m.udpQueueMemory(u); ok {
		t.Fatal("reported a precise cost for an unknown route")
	}
	if fits, ok := u.packetFits(m, known); !ok || !fits {
		t.Fatal("ample space should not require a precise memory charge")
	}
	u.takes = 512
	if _, ok := u.packetFits(m, known); ok {
		t.Fatal("resolved an ambiguous memory charge")
	}
	u.takes = 64
	if fits, ok := u.packetFits(m, known); !ok || fits {
		t.Fatal("byte budget alone decides the drop")
	}
	u.removePacket(m)
	if cost, ok := m.udpQueueMemory(u); !ok || cost != 1536 {
		t.Fatalf("draining uncertainty: memory=%d known=%t", cost, ok)
	}
}

func TestLegacyUDPSenderBackOnLoopback(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		m.mbufs = layoutFor(288, 288)
		v4, v6 := m.udpEnd(false, false), m.udpEnd(true, false)
		m.udpHold(v4, 50001, false)
		m.udpHold(v6, 50002, false)
		d := snapDecoder{m: m, sockets: map[uint32]*socket{1: {}}, pairs: map[uint32]*socketPair{1: {id: 100}}}
		d.decodeSocket(&snapSocket{ID: 1, PairID: 1, ProtoKind: "udp", UDP: &snapUDP{
			Info: udpPCBInfo{LastOutIf: 1}, Six: true, Any: true, Port: 51000, Sends: udpSends,
		}})
		f := newSocketFD(d.sockets[1], 2)
		send := func(s *socket, n int, want udpHeadroom, known bool) {
			u := s.udpProto()
			src := f.sock.udpProto()
			dest := src.address(u.port, false, !u.six)
			p.write(dataAddr, dest)
			if result := p.udpSend(f, make([]byte, n), 0, dataAddr, uint64(len(dest)), nil); result != int64(n) || len(u.waiting) != 1 {
				t.Errorf("sendto %d: %d, queued=%d", n, result, len(u.waiting))
				return
			}
			if got := u.waiting[0].headroom; got != want {
				t.Errorf("sent %d with reservation %d, want %d", n, got, want)
			}
			if cost, ok := m.udpQueueMemory(u); ok != known || want == udpRoomIPv6 && cost != 3584 {
				t.Errorf("%d bytes: memory=%d known=%t", n, cost, ok)
			}
			u.removePacket(m)
		}
		send(v4, 1, udpRoomUnknown, true)
		send(v4, 237, udpRoomUnknown, false)
		send(v4, 237, udpRoomUnknown, false)
		send(v6, 1, udpRoomUnknown, true)
		send(v4, 237, udpRoomIPv6, true)
	})
}

func TestUDPMulticastSnapshot(t *testing.T) {
	m := &Machine{mbufs: layoutFor(288, 288)}
	for _, tc := range []struct {
		packet udpDatagram
		cost   int
	}{
		{udpDatagram{multicast: true, older: true, overhead: 32, data: make([]byte, 32), headroom: udpRoomNone}, 1536},
		{udpDatagram{multicast: true, older: true, overhead: 32, data: make([]byte, 33), headroom: udpRoomNone}, 2048},
		{udpDatagram{multicast: true, overhead: 60, data: make([]byte, 2000), headroom: udpRoomIPv6}, 6144},
	} {
		d := m.fromSnapUDPDatagram(toSnapUDPDatagram(tc.packet))
		if cost, high := m.mbufs.udpChargeBounds(d); !d.multicast || cost != high || cost != tc.cost {
			t.Errorf("multicast %d: restored=%t cost=%d..%d, want %d", len(d.data), d.multicast, cost, high, tc.cost)
		}
	}
}

func TestUDPLegacyCopy(t *testing.T) {
	m := &Machine{mbufs: layoutFor(288, 288)}
	for _, tc := range []struct {
		size, low, high int
	}{
		{32, 1536, 3584},
		{33, 1536, 4096},
		{100, 1536, 4096},
		{1000, 3584, 4096},
		{1985, 3584, 6144},
	} {
		d := m.fromSnapUDPDatagram(snapUDPDatagram{Older: true, Overhead: 32, Data: make([]byte, tc.size)})
		again := m.fromSnapUDPDatagram(toSnapUDPDatagram(d))
		for _, packet := range []udpDatagram{d, again} {
			if lo, hi := m.mbufs.udpChargeBounds(packet); lo != tc.low || hi != tc.high {
				t.Errorf("legacy %d: %d..%d, want %d..%d", tc.size, lo, hi, tc.low, tc.high)
			}
		}
	}
	// A prior IPv6 send over Ethernet can leave 64 bytes of
	// headroom, carrying the next packet past MHLEN or MCLBYTES.
	for _, tc := range []struct{ n, low, high int }{
		{225, 1536, 3584}, {1985, 3584, 5632},
	} {
		d := m.fromSnapUDPDatagram(snapUDPDatagram{Overhead: 60, Data: make([]byte, tc.n)})
		for range 2 {
			if lo, hi := m.mbufs.udpChargeBounds(d); lo != tc.low || hi != tc.high {
				t.Errorf("legacy IPv6 %d: %d..%d", tc.n, lo, hi)
			}
			d = m.fromSnapUDPDatagram(toSnapUDPDatagram(d))
		}
	}
	// A new send from a restored socket knows whether the packet
	// was copied even if the previous reservation is unavailable.
	for _, tc := range []struct {
		older, group    bool
		size, low, high int
	}{
		{true, false, 100, 512, 512},
		{true, true, 1000, 3072, 3072},
		{true, true, 257, 1024, 3072},
		{false, true, 1000, 2560, 2560},
	} {
		d := udpDatagram{older: tc.older, multicast: tc.group, data: make([]byte, tc.size)}
		packet := m.fromSnapUDPDatagram(toSnapUDPDatagram(d))
		if lo, hi := m.mbufs.udpDataBounds(packet); lo != tc.low || hi != tc.high {
			t.Errorf("%+v: %d..%d", tc, lo, hi)
		}
	}
}

func TestUDPAfterOutsideSend(t *testing.T) {
	// Older snapshots could record either headroom after a host
	// send followed by a loopback send. Neither identifies the cache.
	for _, room := range []udpHeadroom{udpRoomUnknown, udpRoomExternal} {
		p := newProcess(t)
		onMain(func() {
			m := p.m
			m.mbufs = layoutFor(288, 288)
			r := m.udpEnd(false, false)
			m.udpHold(r, 50001, false)
			u := r.udpProto()
			u.takes = 65536
			d := snapDecoder{m: m, sockets: map[uint32]*socket{1: {}}, pairs: map[uint32]*socketPair{1: {id: 100}}}
			d.decodeSocket(&snapSocket{ID: 1, PairID: 1, ProtoKind: "udp", UDP: &snapUDP{
				Info: udpPCBInfo{LastOutIf: 1, Headroom: room}, Sent: true, Any: true, Port: 51000, Sends: udpSends,
			}})
			f := newSocketFD(d.sockets[1], 2)
			p.write(dataAddr, tcpName(false, u.port))
			for i := 0; i < 20; i++ {
				if got := p.udpSend(f, make([]byte, 100), 0, dataAddr, 16, nil); got != 100 || len(u.waiting) != i+1 {
					t.Errorf("room %d, send %d: result %d, queued %d", room, i, got, len(u.waiting))
					return
				}
			}
		})
	}
}

func TestUDPMixedIngress(t *testing.T) {
	m := &Machine{mbufs: layoutFor(288, 288)}
	u := &udp{takes: 65536}
	for i := 0; i < 8; i++ {
		u.enqueuePacket(udpDatagram{from: tcpName(false, 50001), older: true, overhead: 32, data: make([]byte, 100)})
	}
	// Mac bridge100, peer on a private VZ interface. Eight packets
	// used 12288 bytes, then one byte from lo0 brought it to 13824.
	loop := udpDatagram{older: true, overhead: 32, data: []byte{1}, headroom: udpRoomIPv4}
	if fits, known := u.packetFits(m, loop); !known || !fits {
		t.Fatal("incoming packets prevented a loopback send")
	}
	if u.least > 12288 || u.most < 12288 || u.least == u.most {
		t.Fatalf("incoming charges %d..%d", u.least, u.most)
	}
	u.enqueuePacket(loop)
	u.accountPackets(m)
	if u.least > 13824 || u.most < 13824 {
		t.Fatalf("mixed charges %d..%d", u.least, u.most)
	}
	for range 8 {
		u.removePacket(m)
	}
	if cost, ok := m.udpQueueMemory(u); !ok || cost != 1536 {
		t.Fatalf("remaining loopback packet: %d known=%t", cost, ok)
	}
}
