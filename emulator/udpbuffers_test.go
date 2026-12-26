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
	u.takes = 4096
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
			Info: udpPCBInfo{LastOutIf: 1}, Sent: true, Six: true, Any: true, Port: 51000, Sends: udpSends,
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
		if cost, ok := m.mbufs.udpCharge(d); !d.multicast || !ok || cost != tc.cost {
			t.Errorf("multicast %d: restored=%t cost=%d known=%t, want %d", len(d.data), d.multicast, cost, ok, tc.cost)
		}
	}
}
