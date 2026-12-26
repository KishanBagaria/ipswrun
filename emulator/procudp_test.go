package emulator

import "testing"

func TestSnapshotUDPPCBInfo(t *testing.T) {
	want := udpPCBInfo{Headroom: udpRoomIPv6, Generation: 12, Anonymous: true, FromAny: true, SendResized: true, ReceiveResized: true}
	u := &udp{info: want, waiting: []udpDatagram{
		{data: make([]byte, 257), older: true, overhead: 16, headroom: udpRoomNone},
		{data: make([]byte, 257), older: true, overhead: 32, headroom: udpRoomIPv4},
	}}
	e := snapEncoder{pairIDs: make(map[*socketPair]uint32)}
	s := &socket{proto: u, pair: &socketPair{id: 1}, privileged: true, selecting: [2]bool{true, false}}
	saved := e.encodeSocket(s, 1)
	u.info = udpPCBInfo{}
	d := snapDecoder{sockets: map[uint32]*socket{1: {}}, pairs: map[uint32]*socketPair{saved.PairID: {id: 1}}}
	d.decodeSocket(&saved)
	m := Machine{mbufs: layoutFor(288, 288)}
	if memory, ok := m.udpQueueMemory(d.sockets[1].udpProto()); !ok || memory != 1536+3584 {
		t.Fatalf("restored packets: memory=%d, known=%t", memory, ok)
	}
	if got := d.sockets[1]; !got.privileged || got.selecting != s.selecting {
		t.Fatal("lost socket privilege or pending select")
	}
	if got := d.sockets[1].udpProto().info; got != want {
		t.Fatalf("restored PCB %+v, want %+v", got, want)
	}
}

func TestUDPQueueMemory(t *testing.T) {
	m := Machine{mbufs: layoutFor(288, 288)}
	u := udp{waiting: []udpDatagram{{overhead: 16, older: true}, {overhead: 32, older: true, data: []byte("a")}}}
	if n, ok := m.udpQueueMemory(&u); !ok || n != 3072 {
		t.Fatalf("queued empty IPv4 and tracked IPv4 charges = %d, %t", n, ok)
	}
	for _, d := range []udpDatagram{
		{overhead: 28, data: make([]byte, 237)}, // legacy snapshot without a route
		{overhead: 16, beside: make([]byte, 289)},
		{overhead: 16, from: make([]byte, 16)},
		{overhead: 0},
	} {
		u.waiting = []udpDatagram{d}
		if _, ok := m.udpQueueMemory(&u); ok {
			t.Fatal("unmeasured UDP allocation accepted")
		}
	}
}

func TestUDPDataCharge(t *testing.T) {
	l := layoutFor(288, 288)
	for _, tc := range []struct {
		n     int
		older bool
		room  udpHeadroom
		want  int
	}{
		{0, true, udpRoomNone, 1024},
		{0, false, udpRoomNone, 512},
		{256, true, udpRoomNone, 512},
		{257, true, udpRoomNone, 1024},
		{257, true, udpRoomIPv4, 2560},
		{237, false, udpRoomNone, 512},
		{237, false, udpRoomIPv6, 2560},
		{241, false, udpRoomNone, 2560},
		{1999, false, udpRoomNone, 2560},
		{2000, false, udpRoomNone, 3072},
		{4096, true, udpRoomNone, 5120},
		{4096, true, udpRoomIPv4, 9216},
	} {
		if got, ok := l.udpDataCharge(tc.n, tc.older, tc.room); !ok || got != tc.want {
			t.Errorf("%+v: charge %d known=%t", tc, got, ok)
		}
	}
	old := layoutFor(224, 80)
	if got, ok := old.udpDataCharge(28, false, udpRoomUnknown); !ok || got != 256 {
		t.Fatalf("small legacy datagram: %d %t", got, ok)
	}
	if _, ok := old.udpDataCharge(29, false, udpRoomUnknown); ok {
		t.Fatal("assumed a reservation for a legacy datagram")
	}
	if got, ok := old.udpCharge(udpDatagram{overhead: 28, stamp: make([]byte, 28), beside: make([]byte, 64), data: make([]byte, 29), headroom: udpRoomIPv6}); !ok || got != 2816 {
		t.Fatalf("mcache with packed control: %d %t", got, ok)
	}
}

func TestUDPSavedDestination(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		m := &Machine{mbufs: layoutFor(224, 80)}
		m.mbufs.withoutFlows = legacy
		u := udp{six: true, kept: map[[2]uint64]uint32{}}
		if n := u.recordOverhead(m); n != 28 {
			t.Fatalf("first packet: %d", n)
		}
		want := 60
		if legacy {
			want = 28
		}
		if n := u.recordOverhead(m); n != want {
			t.Fatalf("second packet, legacy=%t: %d", legacy, n)
		}
		u.kept[[2]uint64{levelSix, 61}] = 1
		if n := u.recordOverhead(m); n != 28 {
			t.Fatalf("explicit IPV6_PKTINFO counted twice: %d", n)
		}
	}
}
